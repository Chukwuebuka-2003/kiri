//! `kiri share`: a public HTTPS URL for a local port or container, through
//! the Kiri Share edge (`edge.runkiri.com`, tunnels on `*.runkiri.cloud`).
//!
//! # API (used by the CLI below and by the daemon for the UI)
//!
//! - [`resolve`] turns `3000`, `host:port` or a container name into a [`Target`].
//! - [`start`]`(`[`Options`]`, on_event)` opens a tunnel on its own threads and
//!   returns a [`Handle`]; [`Handle::stop`] closes it. It reconnects by itself
//!   until stopped, refused, or told by the edge not to.
//! - `on_event` gets every [`Event`]: `Connecting`, `Live { url, … }`,
//!   `Request { method, path, status, ms, bytes_in, bytes_out, at }`,
//!   `Notice`, `Reconnecting`, and finally `Ended { reason, error }`.
//! - Account: [`load`] / [`save`] `~/.kiri/share.json` ([`Config`]),
//!   [`login_dev`], [`login_start`] + [`login_poll`] (GitHub device flow),
//!   [`logout`], [`whoami`].
//!
//! # How it works
//!
//! One TLS connection to the edge carries every visitor connection as a
//! numbered stream (`kiri-share-proto`). Threads, not async: one reads the
//! edge connection, and each stream has one thread per direction to the
//! local service. Writes go through a `Mutex<ClientConnection>`; the reader
//! reads the raw socket without the lock and only takes it to decrypt.
//! Per-stream window credit bounds what any stream can buffer.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::io::{self, IsTerminal, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use kiri_share_proto::{self as proto, Msg};
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(unix)]
use crate::client;

const DEFAULT_SERVER: &str = "edge.runkiri.com:443";
/// The edge pings every 30 s; three missed pings means the link is dead.
const IDLE: Duration = Duration::from_secs(90);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

// From build.rs: the release's build key, if this is an official build.
include!(concat!(env!("OUT_DIR"), "/share_build_key.rs"));

/// The build key official releases answer the edge's challenge with (see
/// `kiri_share_proto::attest`), as its id and bytes. `None` in builds made
/// without `KIRI_SHARE_BUILD_KEY`; their tunnels show as unverified.
fn build_key() -> Option<(&'static str, [u8; proto::attest::KEY_LEN])> {
    let (id, masked, pad) = std::hint::black_box(BUILD_KEY)?;
    let mut key = [0u8; proto::attest::KEY_LEN];
    for (k, (m, p)) in key.iter_mut().zip(masked.iter().zip(pad)) {
        *k = m ^ p;
    }
    Some((id, key))
}

// ---------------------------------------------------------------- config

/// `~/.kiri/share.json`.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Edge to use instead of edge.runkiri.com, as `host[:port]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// Random id of this install, so a ban can follow the machine.
    #[serde(default)]
    pub device: String,
}

fn config_path() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
    resolve_config_path(std::env::var_os("KIRI_SHARE_CONFIG"), home, crate::flavor::STATE.get(), cfg!(test))
}

/// Where the sign-in lives: `KIRI_SHARE_CONFIG` when set, else `share.json`
/// in this Kiri's state folder under `home`. In a unit-test binary (this
/// crate's, and kiri-win's, which builds this file as its own module, so
/// `cfg!(test)` holds there too) it is never the person's: each test gets a
/// file of its own in the temp folder, so a test can't sign the installed
/// Kiri out and parallel tests don't share one. Tests that spawn the `kiri`
/// binary give it a `KIRI_SHARE_CONFIG` of their own (tests/common).
fn resolve_config_path(env: Option<std::ffi::OsString>, home: Option<PathBuf>, state: &str, under_test: bool) -> io::Result<PathBuf> {
    if let Some(p) = env.filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    if under_test {
        return Ok(test_config_path());
    }
    let home = home.ok_or_else(|| io::Error::other("HOME is not set"))?;
    Ok(state_file(&home, state))
}

thread_local! {
    /// In a test build, the sign-in file this thread uses: its test's.
    static TEST_FILE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// This test's own sign-in file, chosen once per test: libtest runs each
/// test on a thread named after the test's path (with `--test-threads=1`
/// too: it still spawns one per test), and threads the test starts through
/// [`spawn`] are handed the same file. A thread with no name, or named
/// `main` (a harness that runs tests inline), gets one by its thread id.
fn test_config_path() -> PathBuf {
    TEST_FILE.with(|f| {
        f.borrow_mut()
            .get_or_insert_with(|| {
                let t = std::thread::current();
                let key: String = match t.name().filter(|n| *n != "main") {
                    Some(n) => n.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(100).collect(),
                    None => format!("thread-{}", format!("{:?}", t.id()).chars().filter(char::is_ascii_digit).collect::<String>()),
                };
                std::env::temp_dir().join(format!("kiri-test-share-{}", std::process::id())).join(key).join("share.json")
            })
            .clone()
    })
}

/// `std::thread::spawn` for work that reads or writes the sign-in: the
/// same, except that in a test build the new thread keeps the test's own
/// sign-in file.
pub(crate) fn spawn<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> std::thread::JoinHandle<T> {
    let file = cfg!(test).then(test_config_path);
    std::thread::spawn(move || {
        if let Some(p) = file {
            TEST_FILE.with(|t| *t.borrow_mut() = Some(p));
        }
        f()
    })
}

/// `share.json` in the state folder `state` under `home`: `.kiri` for Kiri,
/// `.kiri-builds` or `.kiri-repro` for a feature app such as Kiri Builds or Kiri
/// Repro, so each keeps its own sign-in beside its other state.
pub(crate) fn state_file(home: &std::path::Path, state: &str) -> PathBuf {
    home.join(state).join("share.json")
}

// ---------------------------------------------------------------- traffic file

/// What a `kiri share` on this computer has served, for the window, which
/// can't see another process's traffic: `~/.kiri/shares/<pid>.json` as
/// `{url, requests, in, out}`, beside the account file. Written every two
/// seconds while it changes, and removed when the share ends; one left by a
/// share that was killed matches no live link, and goes after a day.
struct TrafficFile {
    path: PathBuf,
    url: Mutex<String>,
    counts: [AtomicU64; 3],
    dirty: AtomicBool,
    /// Serializes writes to `path` and `Event::Ended` teardown; once `true`,
    /// neither a timer tick nor a late event can recreate `path` after removal.
    ended: Mutex<bool>,
}

impl TrafficFile {
    fn new(path: PathBuf) -> Self {
        TrafficFile {
            path,
            url: Mutex::new(String::new()),
            counts: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            dirty: AtomicBool::new(false),
            ended: Mutex::new(false),
        }
    }

    fn start() -> Option<Arc<TrafficFile>> {
        let dir = traffic_dir().ok()?;
        std::fs::create_dir_all(&dir).ok()?;
        // Old ones from shares that were killed.
        for e in std::fs::read_dir(&dir).ok()?.flatten() {
            if e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|age| age > Duration::from_secs(86_400))) {
                let _ = std::fs::remove_file(e.path());
            }
        }
        let f = Arc::new(TrafficFile::new(dir.join(format!("{}.json", std::process::id()))));
        let w = f.clone();
        std::thread::spawn(move || {
            while !*w.ended.lock().unwrap_or_else(PoisonError::into_inner) {
                std::thread::sleep(Duration::from_secs(2));
                if w.dirty.swap(false, Ordering::SeqCst) {
                    w.write();
                }
            }
        });
        Some(f)
    }

    fn write(&self) {
        let ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        if *ended {
            return;
        }
        let [r, i, o] = &self.counts;
        let v = json!({
            "url": *self.url.lock().unwrap_or_else(PoisonError::into_inner),
            "requests": r.load(Ordering::Relaxed),
            "in": i.load(Ordering::Relaxed),
            "out": o.load(Ordering::Relaxed),
        });
        // The file holds a shared URL's traffic; readable only by this user.
        let _ = write_private_atomic(&self.path, v.to_string().as_bytes(), false);
    }

    fn on(&self, e: &Event) {
        match e {
            Event::Live { url, .. } => {
                *self.url.lock().unwrap_or_else(PoisonError::into_inner) = url.clone();
                self.write();
            }
            Event::Request(r) => {
                for (c, n) in self.counts.iter().zip([1, r.bytes_in, r.bytes_out]) {
                    c.fetch_add(n, Ordering::Relaxed);
                }
                self.dirty.store(true, Ordering::SeqCst);
            }
            Event::Ended { .. } => {
                let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
                *ended = true;
                let _ = std::fs::remove_file(&self.path);
            }
            _ => {}
        }
    }
}

fn traffic_dir() -> io::Result<PathBuf> {
    Ok(config_path()?.parent().map(|p| p.join("shares")).unwrap_or_else(|| PathBuf::from("shares")))
}

/// Every `kiri share` traffic file on this computer, by link: `url → [requests, in, out]`.
pub fn traffic() -> HashMap<String, [u64; 3]> {
    traffic_dir().map(|d| traffic_in(&d)).unwrap_or_default()
}

fn traffic_in(dir: &std::path::Path) -> HashMap<String, [u64; 3]> {
    let mut out = HashMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return out };
    for e in rd.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")) {
        let Ok(v) = std::fs::read(e.path()).map(|b| serde_json::from_slice::<Value>(&b).unwrap_or_default()) else { continue };
        if let Some(url) = v["url"].as_str().filter(|u| !u.is_empty()) {
            out.insert(url.to_owned(), ["requests", "in", "out"].map(|k| v[k].as_u64().unwrap_or(0)));
        }
    }
    out
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).is_err() {
        // Not expected on unix; fall back to the hasher's random keys.
        for (i, b) in buf.iter_mut().enumerate() {
            *b = std::collections::hash_map::RandomState::new().hash_one(i) as u8;
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// The edge shows a computer's tunnels under this: the same for the app
/// and `kiri share` on one computer, though their device ids can differ
/// (Kiri Dev keeps its own config). A hash of the hardware id, never the id
/// itself; the device id when there is none.
pub fn machine_id(device: &str) -> String {
    static RAW: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let raw = RAW.get_or_init(|| {
        #[cfg(target_os = "macos")]
        let id = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output().ok().and_then(|o| platform_uuid(&String::from_utf8_lossy(&o.stdout)).map(str::to_owned));
        #[cfg(not(target_os = "macos"))]
        let id = std::fs::read_to_string("/etc/machine-id").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        id
    });
    match raw {
        Some(r) => machine_hash(r),
        None => device.to_owned(),
    }
}

fn machine_hash(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("kiri-share-machine:{raw}").as_bytes()).iter().take(12).map(|b| format!("{b:02x}")).collect()
}

/// `IOPlatformUUID` from `ioreg -rd1 -c IOPlatformExpertDevice`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn platform_uuid(ioreg: &str) -> Option<&str> {
    let line = ioreg.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let v = line.split('=').nth(1)?.trim().trim_matches('"');
    (!v.is_empty()).then_some(v)
}

/// This computer's name as people know it: the Mac's Computer Name, else
/// the hostname.
pub fn host_name() -> String {
    static HOST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HOST.get_or_init(|| {
        let run = |cmd: &str, args: &[&str]| std::process::Command::new(cmd).args(args).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        #[cfg(target_os = "macos")]
        let name = run("/usr/sbin/scutil", &["--get", "ComputerName"]).filter(|n| !n.trim().is_empty());
        #[cfg(not(target_os = "macos"))]
        let name = std::env::var("COMPUTERNAME").ok();
        let name = name.or_else(|| std::fs::read_to_string("/etc/hostname").ok()).or_else(|| run("hostname", &[])).unwrap_or_default();
        clean_host(&name)
    })
    .clone()
}

/// One line of at most 64 characters, no control characters.
fn clean_host(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(64).collect()
}

/// Reads the config, creating the device id on first use.
pub fn load() -> io::Result<Config> {
    let path = config_path()?;
    let mut cfg: Config = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e),
    };
    if cfg.device.is_empty() {
        cfg.device = random_hex(16);
        save(&cfg)?;
    }
    // For CI: a token from the dashboard, without signing in.
    if let Ok(t) = std::env::var("KIRI_SHARE_TOKEN")
        && !t.is_empty()
    {
        cfg.token = Some(t);
    }
    Ok(cfg)
}

/// The config as it is, without creating it (or a device id): for
/// diagnostics, which must not leave state behind. `KIRI_SHARE_TOKEN` wins,
/// as in [`load`].
#[cfg_attr(not(unix), allow(dead_code))]
pub fn read_config() -> Config {
    let mut cfg: Config = config_path().ok().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if let Ok(t) = std::env::var("KIRI_SHARE_TOKEN")
        && !t.is_empty()
    {
        cfg.token = Some(t);
    }
    cfg
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_tmp_path(path: &std::path::Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("file"));
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    name.push(format!(".{}.{}.tmp", std::process::id(), seq));
    path.with_file_name(name)
}

/// Writes `bytes` to a unique sibling temp file opened with `create_new(true)`
/// and mode `0600` (so it never follows symlinks or races on a shared `.tmp`
/// filename), cleaning up the temp file on any write or rename error.
fn write_private_atomic(path: &std::path::Path, bytes: &[u8], sync: bool) -> io::Result<()> {
    write_private_atomic_with(path, bytes, sync, || next_tmp_path(path))
}

fn write_private_atomic_with(
    path: &std::path::Path,
    bytes: &[u8],
    sync: bool,
    mut next_tmp: impl FnMut() -> PathBuf,
) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut opened = None;
    for _ in 0..64 {
        let candidate = next_tmp();
        match options.open(&candidate) {
            Ok(f) => {
                opened = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp, mut f) = opened.ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "could not create unique temporary file"))?;
    let write_res = (|| -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        if sync {
            f.sync_all()?;
        }
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Writes the config atomically, readable only by this user (it holds the token).
pub fn save(cfg: &Config) -> io::Result<()> {
    let path = config_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let data = serde_json::to_string_pretty(cfg).map_err(io::Error::other)?;
    write_private_atomic(&path, data.as_bytes(), true)
}

// ---------------------------------------------------------------- the edge

#[derive(Debug, Clone, PartialEq, Eq)]
struct Server {
    host: String,
    port: u16,
    /// Where to dial, when it isn't `host:port` (`KIRI_SHARE_CONNECT`, for tests).
    dial: String,
}

fn parse_server(s: &str) -> (String, u16) {
    let s = s.trim().trim_start_matches("https://").trim_end_matches('/');
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h.to_ascii_lowercase(), p.parse().unwrap_or(443)),
        _ => (s.to_ascii_lowercase(), 443),
    }
}

fn server(cfg: &Config) -> Server {
    let raw = std::env::var("KIRI_SHARE_SERVER").ok().or_else(|| cfg.server.clone()).unwrap_or_else(|| DEFAULT_SERVER.to_owned());
    let (host, port) = parse_server(&raw);
    let dial = std::env::var("KIRI_SHARE_CONNECT").unwrap_or_else(|_| format!("{host}:{port}"));
    Server { host, port, dial }
}

/// Largest `KIRI_SHARE_CA` PEM file accepted (2 MiB) and most certificates
/// read from it, bounding memory even on hostile or misconfigured paths.
const MAX_SHARE_CA_BYTES: u64 = 2 << 20;
const MAX_SHARE_CA_CERTS: usize = 1024;

/// The roots a Share tunnel verifies against: the system's roots merged
/// with webpki's (like the registry client, #303), plus `share_ca`
/// (`KIRI_SHARE_CA`), skipping any certificate rustls refuses to add —
/// the same quiet skip as `platform_certs()` skipping load errors. The
/// merged list comes from places the user doesn't curate (the keychain,
/// `/etc/ssl`), so one anchor rustls won't take shouldn't take every
/// tunnel down. `share_ca`, unlike the merged roots, is chosen on
/// purpose: an explicit CA that doesn't parse is a misconfiguration
/// worth reporting.
fn root_store(
    trusted: &[rustls::pki_types::CertificateDer<'static>],
    share_ca: Option<&std::path::Path>,
) -> io::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(trusted.to_vec());
    if let Some(ca) = share_ca {
        use std::io::Read as _;
        let f = std::fs::File::open(ca).map_err(|e| io::Error::other(format!("KIRI_SHARE_CA: {e}")))?;
        if !f.metadata().map_err(|e| io::Error::other(format!("KIRI_SHARE_CA: {e}")))?.is_file() {
            return Err(io::Error::other("KIRI_SHARE_CA: not a regular file"));
        }
        let mut bytes = Vec::new();
        f.take(MAX_SHARE_CA_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io::Error::other(format!("KIRI_SHARE_CA: {e}")))?;
        if bytes.len() as u64 > MAX_SHARE_CA_BYTES {
            return Err(io::Error::other(format!(
                "KIRI_SHARE_CA: file exceeds {} MiB",
                MAX_SHARE_CA_BYTES >> 20
            )));
        }
        for (i, c) in rustls::pki_types::CertificateDer::pem_slice_iter(&bytes).enumerate() {
            if i >= MAX_SHARE_CA_CERTS {
                return Err(io::Error::other(format!(
                    "KIRI_SHARE_CA: more than {MAX_SHARE_CA_CERTS} certificates"
                )));
            }
            roots
                .add(c.map_err(|e| io::Error::other(format!("KIRI_SHARE_CA: {e}")))?)
                .map_err(|e| io::Error::other(format!("KIRI_SHARE_CA: {e}")))?;
        }
    }
    Ok(roots)
}

fn tls_config(alpn: &[u8]) -> io::Result<Arc<rustls::ClientConfig>> {
    // KIRI_SHARE_CA, if set, is added on top of the merged roots, last.
    let share_ca = std::env::var_os("KIRI_SHARE_CA").map(std::path::PathBuf::from);
    let roots = root_store(&crate::roots::trusted(), share_ca.as_deref())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(c))
}

fn dial(srv: &Server, alpn: &[u8]) -> io::Result<(TcpStream, rustls::ClientConnection)> {
    let mut last = io::Error::other(format!("{} has no address", srv.dial));
    let mut sock = None;
    for addr in srv.dial.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = e,
        }
    }
    let mut sock = sock.ok_or(last)?;
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    let name = ServerName::try_from(srv.host.clone()).map_err(|e| io::Error::other(format!("{}: {e}", srv.host)))?;
    let mut conn = rustls::ClientConnection::new(tls_config(alpn)?, name).map_err(io::Error::other)?;
    // Frames are flushed to the socket as soon as they're written.
    conn.set_buffer_limit(None);
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    Ok((sock, conn))
}

/// One HTTPS request to the edge's API. Returns the status and JSON body.
fn api(srv: &Server, method: &str, path: &str, body: Option<&Value>, token: Option<&str>) -> io::Result<(u16, Value)> {
    let (sock, conn) = dial(srv, b"http/1.1")?;
    sock.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut s = rustls::StreamOwned::new(conn, sock);
    let payload = body.map(Value::to_string).unwrap_or_default();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: kiri/{}\r\nAccept: application/json\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        srv.host,
        env!("CARGO_PKG_VERSION"),
        payload.len()
    )?;
    s.flush()?;
    let mut raw = Vec::new();
    match s.read_to_end(&mut raw) {
        Ok(_) => {}
        // Servers often close without TLS close_notify after `Connection: close`.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(e) => return Err(e),
    }
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> io::Result<(u16, Value)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "the Kiri Share server sent a malformed answer");
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(bad)?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| bad())?;
    let status = parse_status_line(head.as_bytes()).ok_or_else(bad)?;
    let mut body = raw[split + 4..].to_vec();
    if head.lines().any(|l| l.to_ascii_lowercase().replace(' ', "") == "transfer-encoding:chunked") {
        body = dechunk(&body).ok_or_else(bad)?;
    }
    Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = b.windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&b[..line_end]).ok()?;
        let size = usize::from_str_radix(size_str.split(';').next()?.trim(), 16).ok()?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

fn api_error(v: &Value, status: u16) -> io::Error {
    io::Error::other(v["error"].as_str().map(str::to_owned).unwrap_or_else(|| format!("the Kiri Share server answered {status}")))
}

/// Kiri Cloud's diagnostics intake, `POST /v1/reports` on the same edge
/// (`KIRI_SHARE_SERVER` and the config's `server` move it, as for sharing).
/// `signed` sends the Kiri Cloud token when there is one, so a report the
/// person sent can be answered; crashes always go without it, so they never
/// name the person's GitHub account. See `crate::diag::report` (and
/// crates/kiri-win/src/diag.rs on Windows).
pub fn post_report(body: &Value, signed: bool) -> io::Result<(u16, Value)> {
    let cfg = read_config();
    api(&server(&cfg), "POST", "/v1/reports", Some(body), cfg.token.as_deref().filter(|_| signed))
}

// ---------------------------------------------------------------- account

/// Signs in without GitHub. Only edges started with `--dev` allow it.
pub fn login_dev(login: &str) -> io::Result<String> {
    let mut cfg = load()?;
    let (status, v) = api(&server(&cfg), "POST", "/v1/login/dev", Some(&json!({ "login": login, "device": cfg.device })), None)?;
    finish_login(&mut cfg, status, &v)
}

fn finish_login(cfg: &mut Config, status: u16, v: &Value) -> io::Result<String> {
    let (Some(token), Some(login)) = (v["token"].as_str(), v["login"].as_str()) else {
        return Err(api_error(v, status));
    };
    cfg.token = Some(token.to_owned());
    cfg.login = Some(login.to_owned());
    save(cfg)?;
    Ok(login.to_owned())
}

/// GitHub device flow, step one: the code the person types at `verification_uri`.
#[derive(Debug, Clone)]
pub struct DeviceCode {
    pub user_code: String,
    pub verification_uri: String,
    pub interval: Duration,
    pub expires: Instant,
    device_code: String,
}

pub fn login_start() -> io::Result<DeviceCode> {
    let cfg = load()?;
    let (status, v) = api(&server(&cfg), "POST", "/v1/login/start", Some(&json!({})), None)?;
    let (Some(device_code), Some(user_code), Some(uri)) = (v["device_code"].as_str(), v["user_code"].as_str(), v["verification_uri"].as_str()) else {
        return Err(api_error(&v, status));
    };
    Ok(DeviceCode {
        device_code: device_code.to_owned(),
        user_code: user_code.to_owned(),
        verification_uri: uri.to_owned(),
        interval: Duration::from_secs(v["interval"].as_u64().unwrap_or(5).clamp(1, MAX_DEVICE_CODE_SECS)),
        expires: device_code_deadline(Instant::now(), v["expires_in"].as_u64().unwrap_or(900)),
    })
}

/// The longest a sign-in code is waited on, and the longest wait between
/// polls, whatever the edge says: its numbers are untrusted, and
/// `u64::MAX` seconds overflowed `Instant + Duration` (a panic).
const MAX_DEVICE_CODE_SECS: u64 = 3600;

fn device_code_deadline(now: Instant, expires_in: u64) -> Instant {
    let ttl = Duration::from_secs(expires_in.min(MAX_DEVICE_CODE_SECS));
    now.checked_add(ttl).unwrap_or(now)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginPoll {
    /// Not approved yet; ask again after this long.
    Pending(Duration),
    /// Signed in as this GitHub login; the token is saved.
    Done(String),
}

/// GitHub device flow, step two. Call every `interval` until `Done`.
pub fn login_poll(code: &DeviceCode) -> io::Result<LoginPoll> {
    if Instant::now() > code.expires {
        return Err(io::Error::other("the sign-in code expired; run `kiri share login` again"));
    }
    let mut cfg = load()?;
    let (status, v) = api(&server(&cfg), "POST", "/v1/login/poll", Some(&json!({ "device_code": code.device_code, "device": cfg.device })), None)?;
    if status == 202 {
        let extra = if v["slow_down"].as_bool() == Some(true) { Duration::from_secs(5) } else { Duration::ZERO };
        return Ok(LoginPoll::Pending(code.interval + extra));
    }
    finish_login(&mut cfg, status, &v).map(LoginPoll::Done)
}

pub fn logout() -> io::Result<()> {
    let mut cfg = load()?;
    cfg.token = None;
    cfg.login = None;
    save(&cfg)
}

/// The account and its limits, as the edge reports them.
pub fn whoami() -> io::Result<Value> {
    let cfg = load()?;
    let token = cfg.token.as_deref().ok_or_else(|| io::Error::other("not signed in; run `kiri share login`"))?;
    let (status, v) = api(&server(&cfg), "GET", "/v1/whoami", None, Some(token))?;
    if status == 401 {
        return Err(io::Error::other("your sign-in is no longer valid; run `kiri share login`"));
    }
    if status != 200 {
        return Err(api_error(&v, status));
    }
    Ok(v)
}

// ---------------------------------------------------------------- single sign-on

/// What Kiri Cloud knows about a work email's company
/// (`GET /v1/sso/discover?email=`): the team whose verified domain it is,
/// and its single sign-on provider when Kiri Cloud names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    pub sso: bool,
    pub team: Option<DiscoveredTeam>,
    pub provider: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTeam {
    pub slug: String,
    pub name: String,
}

/// Whether `email` looks like an email address worth asking about.
pub fn plausible_email(email: &str) -> bool {
    let e = email.trim();
    let Some((user, domain)) = e.split_once('@') else { return false };
    (3..=254).contains(&e.len())
        && !user.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && !e.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A team's short name as Kiri Cloud spells it: lower-case letters, digits, `-`, `_` and `.`.
fn valid_slug(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
}

/// A short, plain name from Kiri Cloud (a team's or a provider's), or none.
fn plain_text(v: &Value, max: usize) -> Option<String> {
    let s: String = v.as_str()?.chars().filter(|c| !c.is_control()).take(max).collect();
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn parse_discovery(v: &Value) -> Discovery {
    let team = v["team"]["slug"].as_str().map(|s| s.trim().to_ascii_lowercase()).filter(|s| valid_slug(s)).map(|slug| DiscoveredTeam {
        name: plain_text(&v["team"]["name"], 80).unwrap_or_else(|| slug.clone()),
        slug,
    });
    Discovery { sso: v["sso"].as_bool() == Some(true) && team.is_some(), provider: plain_text(&v["provider"], 40).filter(|_| team.is_some()), team }
}

fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The discover request for `email`: the server is the one this person
/// signs in to (`server(cfg)`: Kiri Cloud's edge by default, or their own
/// server from `KIRI_SHARE_SERVER` or the config's `server`), since that is
/// the Kiri Cloud that knows their company. It is asked anonymously: never a
/// token, signed in or not, so looking up an email can't tie it to an account.
fn discover_request(cfg: &Config, email: &str) -> (Server, String, Option<String>) {
    (server(cfg), format!("/v1/sso/discover?email={}", encode_query_component(email.trim())), None)
}

/// Finds the company a work email belongs to (Kiri Cloud's verified
/// domains). Nothing is signed in: the window only says what it found. An
/// email that doesn't look like one is `InvalidInput` without asking; any
/// other error is the server's or the network's.
pub fn sso_discover(email: &str) -> io::Result<Discovery> {
    if !plausible_email(email) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "enter your work email address"));
    }
    let (srv, path, token) = discover_request(&read_config(), email);
    let (status, v) = api(&srv, "GET", &path, None, token.as_deref())?;
    match status {
        200 => Ok(parse_discovery(&v)),
        _ => Err(api_error(&v, status)),
    }
}

// ---------------------------------------------------------------- reserved names

/// A signed-in API call: the saved token, and a plain message when it has expired.
fn signed_in(method: &str, path: &str, body: Option<&Value>) -> io::Result<(u16, Value)> {
    let cfg = load()?;
    let token = cfg.token.as_deref().ok_or_else(|| io::Error::other("not signed in; run `kiri share login`"))?;
    let (status, v) = api(&server(&cfg), method, path, body, Some(token))?;
    if status == 401 {
        return Err(io::Error::other("your sign-in is no longer valid; run `kiri share login`"));
    }
    Ok((status, v))
}

/// The account's reserved names, how many its plan allows, and names Kiri
/// Cloud recently didn't approve.
#[derive(Debug, Clone, Default)]
pub struct Names {
    pub items: Vec<ReservedName>,
    pub limit: Option<u64>,
    pub refused: Vec<RefusedName>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedName {
    pub name: String,
    pub url: String,
    pub in_use: bool,
    /// Asked for and waiting for review: held for this account, but shares
    /// get a random address until it's approved.
    pub pending: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedName {
    pub name: String,
    pub reason: String,
}

fn reserved_name(v: &Value) -> ReservedName {
    ReservedName {
        name: v["name"].as_str().unwrap_or_default().to_owned(),
        url: v["url"].as_str().unwrap_or_default().to_owned(),
        in_use: v["in_use"].as_bool().unwrap_or(false),
        // Edges from before review send no status: approved.
        pending: v["status"].as_str() == Some("pending"),
        created_at: v["created_at"].as_str().unwrap_or_default().to_owned(),
    }
}

pub fn names() -> io::Result<Names> {
    let (status, v) = signed_in("GET", "/v1/names", None)?;
    if status != 200 {
        return Err(api_error(&v, status));
    }
    let refused = v["refused"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| RefusedName { name: r["name"].as_str().unwrap_or_default().to_owned(), reason: r["reason"].as_str().unwrap_or_default().to_owned() })
        .collect();
    Ok(Names { items: v["items"].as_array().into_iter().flatten().map(reserved_name).collect(), limit: v["limit"].as_u64(), refused })
}

/// Asks to reserve `name` for this account. Kiri Cloud reviews each name
/// (202, `pending`); once approved `--name NAME` gets exactly
/// `NAME.<tunnel domain>`, and nobody else can use it.
pub fn reserve(name: &str) -> io::Result<ReservedName> {
    let (status, v) = signed_in("POST", "/v1/names", Some(&json!({ "name": name })))?;
    match status {
        200..=202 => Ok(reserved_name(&v)),
        403 if v["error"].as_str().is_some_and(|e| e.contains("isn't open")) => Err(api_error(&v, status)),
        403 => Err(io::Error::other(format!(
            "{}. Release one with `kiri share release NAME`, or see your names with `kiri share names`.",
            v["error"].as_str().unwrap_or("your plan's reserved names are all in use").trim_end_matches('.')
        ))),
        _ => Err(api_error(&v, status)),
    }
}

pub fn release(name: &str) -> io::Result<()> {
    let (status, v) = signed_in("DELETE", &format!("/v1/names/{}", name.to_ascii_lowercase()), None)?;
    match status {
        200 | 204 => Ok(()),
        404 => Err(io::Error::other(format!("`{name}` isn't one of your reserved names"))),
        _ => Err(api_error(&v, status)),
    }
}

// ---------------------------------------------------------------- the account's tunnels

/// A live tunnel on the account, from any of its computers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveTunnel {
    pub name: String,
    /// The name without the suffix the edge added: `flower-demo`.
    pub label: String,
    pub url: String,
    /// See [`machine_id`]; empty from clients older than it.
    pub machine: String,
    pub device: String,
    pub host: String,
    /// `app` or `cli`.
    pub kind: String,
    /// What opened it, as it told the edge: `Kiri Dev 0.9.4`, `kiri 0.9.4`.
    pub client: String,
    pub target: String,
    /// Unix seconds.
    pub started: u64,
}

/// The account's live tunnels and how many its plan allows at once.
#[derive(Debug, Clone, Default)]
pub struct LiveTunnels {
    pub items: Vec<LiveTunnel>,
    pub limit: Option<u64>,
}

fn live_tunnel(v: &Value) -> LiveTunnel {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    LiveTunnel {
        name: s("name"),
        label: Some(s("label")).filter(|l| !l.is_empty()).unwrap_or_else(|| s("name")),
        url: s("url"),
        machine: s("machine"),
        device: s("device"),
        host: s("host"),
        kind: s("kind"),
        client: s("client"),
        target: s("target"),
        started: v["started"].as_u64().unwrap_or(0),
    }
}

/// Every live tunnel on the account, whichever computer opened it.
pub fn tunnels() -> io::Result<LiveTunnels> {
    let (status, v) = signed_in("GET", "/v1/tunnels/live", None)?;
    match status {
        200 => Ok(LiveTunnels { items: v["items"].as_array().into_iter().flatten().map(live_tunnel).collect(), limit: v["limit"].as_u64() }),
        404 => Err(io::Error::new(io::ErrorKind::Unsupported, "this Kiri Cloud can't list tunnels")),
        _ => Err(api_error(&v, status)),
    }
}

/// Closes one of the account's tunnels, wherever it runs. The edge tells
/// the computer running it that it was stopped from this one.
pub fn close_tunnel(name: &str) -> io::Result<()> {
    let (status, v) = signed_in("DELETE", &format!("/v1/tunnels/{name}"), Some(&json!({ "host": host_name() })))?;
    match status {
        200 | 204 => Ok(()),
        404 => Err(io::Error::other(format!("{name} isn't live any more"))),
        _ => Err(api_error(&v, status)),
    }
}

/// What `kiri PORT --name NAME` did about reserving NAME first.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AutoReserve {
    /// Already this account's.
    Mine,
    /// This account asked for it and it's waiting for review.
    Waiting,
    /// Reserved just now (an edge from before review).
    Reserved(String),
    /// Asked for just now; waiting for review.
    Requested(String),
    /// Every slot is used: the tunnel gets NAME-xxxxxx.
    Full(u64),
    /// Someone else's, blocked or invalid: the edge decides the address.
    Unavailable,
}

/// Reserves NAME when it's free and a slot is left, so `--name` gives the
/// exact address. Never stops the tunnel: any failure just leaves the edge to
/// pick the address as before.
fn auto_reserve(name: &str) -> io::Result<AutoReserve> {
    let name = name.to_ascii_lowercase();
    let mine = names()?;
    if let Some(n) = mine.items.iter().find(|n| n.name == name) {
        return Ok(if n.pending { AutoReserve::Waiting } else { AutoReserve::Mine });
    }
    if let Some(limit) = mine.limit
        && mine.items.len() as u64 >= limit
    {
        return Ok(AutoReserve::Full(limit));
    }
    let (status, v) = signed_in("GET", &format!("/v1/names/check?name={name}"), None)?;
    if status != 200 || v["available"].as_bool() != Some(true) {
        return Ok(AutoReserve::Unavailable);
    }
    Ok(match reserve(&name) {
        Ok(r) if r.pending => AutoReserve::Requested(r.url),
        Ok(r) => AutoReserve::Reserved(r.url),
        Err(_) => AutoReserve::Unavailable,
    })
}

// ---------------------------------------------------------------- targets

/// What a tunnel forwards to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    /// `host:port` to connect to for each visitor connection.
    pub addr: String,
    /// Suggested first label of the public hostname (a container name), or empty.
    pub label: String,
    /// How to describe it to people, such as `localhost:3000` or `web (localhost:8080)`.
    pub display: String,
}

/// Whether `kiri ARG` means "share this": a port number or `host:port`.
/// No Kiri or docker command looks like either.
pub fn is_shorthand(arg: &str) -> bool {
    port_or_addr(arg).is_some()
}

fn is_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

/// A target that isn't one of this machine's own loopback or unspecified names
/// or addresses. Sharing it puts a public URL in front of a service that lives
/// elsewhere on the machine's network, so the tunnel warns about it.
fn target_is_global(t: &Target) -> bool {
    let Some((host, _)) = t.addr.rsplit_once(':') else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => !is_local_ip(ip),
        Err(_) => true,
    }
}

fn non_local_warning(t: &Target) -> Option<String> {
    target_is_global(t).then(|| {
        format!(
            "`{}` is not localhost: the public URL reaches it, whoever has the link.",
            t.display
        )
    })
}

fn port_or_addr(arg: &str) -> Option<Target> {
    if !arg.is_empty() && arg.len() <= 5 && arg.bytes().all(|b| b.is_ascii_digit()) {
        let port: u16 = arg.parse().ok().filter(|p| *p > 0)?;
        let addr = format!("localhost:{port}");
        return Some(Target { addr: addr.clone(), label: String::new(), display: addr });
    }
    let (host, port) = arg.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    let local = matches!(host, "localhost" | "127.0.0.1" | "::1" | "0.0.0.0");
    let label = if local || host.parse::<std::net::IpAddr>().is_ok() { String::new() } else { host.split('.').next().unwrap_or("").to_owned() };
    let addr = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    Some(Target { addr: addr.clone(), label, display: addr })
}

/// The first published TCP port of a container, as Docker's inspect JSON
/// describes it; lowest container port first.
fn published_port(inspect: &Value, want: Option<u16>) -> Option<String> {
    let ports = inspect["NetworkSettings"]["Ports"].as_object()?;
    let mut found: Vec<(u16, String)> = Vec::new();
    for (key, bindings) in ports {
        let Some(cport) = key.strip_suffix("/tcp").and_then(|p| p.parse::<u16>().ok()) else { continue };
        for b in bindings.as_array().into_iter().flatten() {
            let Some(hport) = b["HostPort"].as_str().filter(|p| !p.is_empty()) else { continue };
            if want.is_some_and(|w| hport.parse::<u16>().ok() != Some(w)) {
                continue;
            }
            let host = match b["HostIp"].as_str().unwrap_or("") {
                "" | "0.0.0.0" | "::" => "localhost".to_owned(),
                ip if ip.contains(':') => format!("[{ip}]"),
                ip => ip.to_owned(),
            };
            found.push((cport, format!("{host}:{hport}")));
        }
    }
    found.sort();
    found.into_iter().next().map(|(_, a)| a)
}

/// `3000`, `host:port`, or the name of a Kiri container with a published port.
pub fn resolve(arg: &str) -> io::Result<Target> {
    if let Some(t) = port_or_addr(arg) {
        return Ok(t);
    }
    container_target(arg)
}

/// [`resolve`] with the container lookup supplied: `inspect` answers the
/// engine's `GET /containers/{name}/json`, `Ok(None)` when there is no such
/// container. The windows (Mac and Windows) look containers up through
/// their own clients. A container is shared on `port`, one of the host ports
/// it publishes (the Share picker's choice), or its first when None.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn resolve_port_via(arg: &str, port: Option<u16>, inspect: impl FnOnce(&str) -> io::Result<Option<Value>>) -> io::Result<Target> {
    if let Some(t) = port_or_addr(arg) {
        return Ok(t);
    }
    match inspect(arg)? {
        Some(c) => container_from(arg, &c, port),
        None => Err(io::Error::other(format!("no port or container named `{arg}`"))),
    }
}

#[cfg(unix)]
fn container_target(arg: &str) -> io::Result<Target> {
    if !client::alive() {
        return Err(io::Error::other(format!("`{arg}` isn't a port, and Kiri isn't running to look up a container by that name")));
    }
    let r = client::request("GET", &format!("/containers/{arg}/json"), None)?;
    if r.status == 404 {
        return Err(io::Error::other(format!("no port or container named `{arg}`")));
    }
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    container_from(arg, &r.json(), None)
}

/// A running container's published port as a target, from its inspect JSON.
#[cfg_attr(not(unix), allow(dead_code))]
fn container_from(arg: &str, c: &Value, port: Option<u16>) -> io::Result<Target> {
    let name = c["Name"].as_str().unwrap_or(arg).trim_start_matches('/').to_owned();
    if c["State"]["Running"].as_bool() != Some(true) {
        return Err(io::Error::other(format!("container `{name}` isn't running; start it with `kiri start {name}`")));
    }
    let addr = published_port(c, port).ok_or_else(|| match port {
        Some(p) if published_port(c, None).is_some() => io::Error::other(format!("container `{name}` doesn't publish port {p}")),
        _ => io::Error::other(format!("container `{name}` publishes no ports; run it with -p (for example `kiri run -p 8080:80 …`) or share a port number")),
    })?;
    Ok(Target { display: format!("{name} ({addr})"), label: name, addr })
}

/// `kiri share` on Windows has no client of the engine; Kiri's window there
/// looks containers up through [`resolve_port_via`].
#[cfg(windows)]
fn container_target(arg: &str) -> io::Result<Target> {
    Err(io::Error::other(format!("`{arg}` isn't a port; container names are not supported by `kiri share` on Windows yet")))
}

// ---------------------------------------------------------------- HTTP peeking

/// `GET /path HTTP/1.1` at the start of a stream → method and path.
pub fn parse_request_line(b: &[u8]) -> Option<(String, String)> {
    let end = b.iter().take(8192).position(|&c| c == b'\r' || c == b'\n')?;
    let line = std::str::from_utf8(&b[..end]).ok()?;
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || method.is_empty() || method.len() > 16 || !method.bytes().all(|c| c.is_ascii_uppercase()) || !version.starts_with("HTTP/") {
        return None;
    }
    Some((method.to_owned(), path.to_owned()))
}

/// `HTTP/1.1 200 OK` at the start of a response → 200.
pub fn parse_status_line(b: &[u8]) -> Option<u16> {
    let rest = b.strip_prefix(b"HTTP/1.")?;
    let rest = rest.get(1..)?.strip_prefix(b" ")?;
    let code = rest.get(..3)?;
    if !code.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|&c| c != b' ' && c != b'\r' && c != b'\n') {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

// ---------------------------------------------------------------- tunnels

/// Basic Auth credentials enforced by the local share proxy before dialing
/// `target`.
///
/// If the configured string contains `:` (`user:pass`), both username and
/// password must match in constant time. Otherwise (`passcode`), any username
/// (including empty) is accepted as long as the password matches `passcode`.
/// `Debug` redacts the secret so it never reaches logs or error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareAuth {
    user: Option<String>,
    pass: String,
}

impl std::fmt::Debug for ShareAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareAuth([redacted])")
    }
}

impl ShareAuth {
    /// Parses `USER:PASS` or `PASSCODE`. Rejects empty passcodes, empty
    /// passwords after `:`, and control characters (`\r`, `\n`, `\0`).
    pub fn parse(raw: &str) -> io::Result<Self> {
        if raw.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "auth passcode cannot be empty"));
        }
        if raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "auth passcode cannot contain control characters"));
        }
        if let Some((user, pass)) = raw.split_once(':') {
            if pass.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "auth password after ':' cannot be empty"));
            }
            Ok(Self { user: Some(user.to_owned()), pass: pass.to_owned() })
        } else {
            Ok(Self { user: None, pass: raw.to_owned() })
        }
    }

    fn matches_header(&self, header_val: &str) -> bool {
        let Some((got_user, got_pass)) = decode_basic_auth(header_val) else {
            return false;
        };
        match &self.user {
            Some(user) => ct_eq(&got_user, user.as_bytes()) & ct_eq(&got_pass, self.pass.as_bytes()),
            None => ct_eq(&got_pass, self.pass.as_bytes()),
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = usize::from(a.len() != b.len());
    for (i, &x) in a.iter().enumerate() {
        let y = b.get(i).copied().unwrap_or(x);
        diff |= usize::from(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn decode_basic_auth(header_val: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let trimmed = header_val.trim_matches(|c: char| c == ' ' || c == '\t');
    let split = trimmed.find(|c: char| c == ' ' || c == '\t')?;
    let (scheme, rest) = trimmed.split_at(split);
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let b64 = rest.trim_matches(|c: char| c == ' ' || c == '\t');
    let decoded = decode_base64_strict(b64)?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    Some((decoded[..colon].to_vec(), decoded[colon + 1..].to_vec()))
}

fn decode_base64_strict(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let chunks = bytes.len() / 4;
    for (ci, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = ci + 1 == chunks;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !last {
                return None;
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub target: Target,
    /// Preferred first label of the hostname; defaults to `target.label`.
    pub name: Option<String>,
    /// Opened by the app, not `kiri share`: the edge lists it under the
    /// app's name.
    pub app: bool,
    /// Optional Basic Auth protection enforced locally before dialing `target`.
    pub auth: Option<ShareAuth>,
}

/// One visitor request, logged when its stream ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// 0 when the local service never answered.
    pub status: u16,
    pub ms: u64,
    /// Visitor → local service.
    pub bytes_in: u64,
    /// Local service → visitor.
    pub bytes_out: u64,
    pub at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Connecting { server: String },
    /// `domains`: the verified custom domains that also reach this tunnel,
    /// as URLs (empty from edges that don't report them).
    Live { url: String, rate: u32, remaining: u64, warning: bool, domains: Vec<String> },
    Request(Request),
    /// Something the edge or the local side wants the person to know.
    Notice(String),
    Reconnecting { reason: String, delay: Duration },
    /// The tunnel is closed for good. `error` is false when stopped on purpose.
    Ended { reason: String, error: bool },
}

/// A running tunnel. Dropping it leaves the tunnel running; call [`Handle::stop`].
#[derive(Debug)]
// `stop`, `is_finished` and `auth_handle` are for the daemon/window, which hosts tunnels for the UI.
#[allow(dead_code)]
pub struct Handle {
    stop: Arc<Stopper>,
    thread: Option<JoinHandle<()>>,
}

/// Cloneable handle to update a live tunnel's Basic Auth settings without
/// holding any caller lock across stream resets.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ShareAuthHandle {
    stop: Arc<Stopper>,
}

#[allow(dead_code)]
impl ShareAuthHandle {
    pub fn set(&self, auth: Option<ShareAuth>) {
        self.stop.set_auth(auth);
    }
}

#[derive(Debug, Default)]
struct Stopper {
    stopped: Mutex<bool>,
    cv: Condvar,
    /// The live edge socket, shut down to wake the reader.
    sock: Mutex<Option<TcpStream>>,
    /// Active Basic Auth configuration enforced by the local proxy.
    auth: Mutex<Option<ShareAuth>>,
    /// Active session, used to close existing unauthenticated streams if auth is enabled live.
    active: Mutex<Option<std::sync::Weak<Session>>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("target", &self.target.addr).finish()
    }
}

impl Stopper {
    fn with_auth(auth: Option<ShareAuth>) -> Self {
        Self {
            stopped: Mutex::new(false),
            cv: Condvar::new(),
            sock: Mutex::new(None),
            auth: Mutex::new(auth),
            active: Mutex::new(None),
        }
    }

    fn current_auth(&self) -> Option<ShareAuth> {
        self.auth.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set_auth(&self, auth: Option<ShareAuth>) {
        let enabling = auth.is_some();
        *self.auth.lock().unwrap_or_else(PoisonError::into_inner) = auth;
        if enabling {
            let sess = self
                .active
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .and_then(std::sync::Weak::upgrade);
            if let Some(sess) = sess {
                sess.reset_all_streams();
            }
        }
    }

    fn is_stopped(&self) -> bool {
        *self.stopped.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sleeps up to `d`; returns true if stopped meanwhile.
    fn sleep(&self, d: Duration) -> bool {
        let g = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        let (g, _) = self.cv.wait_timeout_while(g, d, |s| !*s).unwrap_or_else(PoisonError::into_inner);
        *g
    }
}

#[allow(dead_code)]
impl Handle {
    /// Closes the tunnel and waits for its threads to wind down.
    pub fn stop(mut self) {
        self.signal();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    pub fn auth_handle(&self) -> ShareAuthHandle {
        ShareAuthHandle { stop: self.stop.clone() }
    }

    pub fn set_auth(&self, auth: Option<ShareAuth>) {
        self.stop.set_auth(auth);
    }

    fn signal(&self) {
        *self.stop.stopped.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.stop.cv.notify_all();
        if let Some(s) = self.stop.sock.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }

    /// Waits until the tunnel ends on its own (refused, taken down, stopped).
    pub fn wait(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

type OnEvent = Arc<dyn Fn(Event) + Send + Sync>;

/// Opens a tunnel. Fails at once only if not signed in; everything after
/// that, including the first connection, is reported through `on_event`.
pub fn start(opts: Options, on_event: impl Fn(Event) + Send + Sync + 'static) -> io::Result<Handle> {
    let cfg = load()?;
    let token = cfg.token.clone().ok_or_else(|| io::Error::other("not signed in; run `kiri share login`"))?;
    let srv = server(&cfg);
    let stop = Arc::new(Stopper::with_auth(opts.auth.clone()));
    let on_event: OnEvent = Arc::new(move |e: Event| {
        log_event(&e);
        on_event(e)
    });
    let s = stop.clone();
    let version = env!("CARGO_PKG_VERSION");
    let client = if opts.app { format!("{} {version}", crate::flavor::APP) } else { format!("kiri {version}") };
    let who = Who { machine: machine_id(&cfg.device), host: host_name(), device: cfg.device, client };
    let thread = std::thread::Builder::new().name("share".into()).spawn(move || run_tunnel(srv, token, who, opts, s, on_event))?;
    Ok(Handle { stop, thread: Some(thread) })
}

/// A tunnel's turns in Kiri's log: up, down, back, ended. Not its
/// requests, and never the token.
fn log_event(e: &Event) {
    #[cfg(unix)]
    match e {
        Event::Live { url, .. } => crate::diag::info!("share connected", url = url),
        Event::Reconnecting { reason, delay } => crate::diag::warn!("share disconnected; reconnecting", reason = reason, delay_ms = delay.as_millis()),
        Event::Ended { reason, error: true } => crate::diag::error!("share ended", reason = reason),
        Event::Ended { error: false, .. } => crate::diag::info!("share stopped"),
        Event::Notice(n) => crate::diag::debug!("share notice", text = n),
        Event::Connecting { .. } | Event::Request(_) => {}
    }
    #[cfg(not(unix))]
    let _ = e;
}

enum End {
    /// Try again.
    Lost(String),
    /// Edge restarting; try again soon.
    Again(String),
    /// Don't try again.
    Final(String),
}

fn backoff(attempt: u32) -> Duration {
    let base = Duration::from_millis(500) * 2u32.pow(attempt.min(6));
    let base = base.min(Duration::from_secs(30));
    // 50–150 %, so a fleet of clients doesn't reconnect in lockstep.
    let jitter = std::collections::hash_map::RandomState::new().hash_one(Instant::now()) % 1000;
    base * (500 + jitter as u32) / 1000
}

/// How long after losing a link its name may still look busy: the edge
/// notices a connection gone quiet only after 90 s, checked every 30 s.
const RECLAIM: Duration = Duration::from_secs(180);

/// The edge refused the name because the link's own last connection, lost a
/// moment ago, still holds it there: worth waiting for, not giving up on.
fn still_closing(reason: &str, lost: Option<Instant>) -> bool {
    lost.is_some_and(|t| t.elapsed() < RECLAIM) && reason.contains("already in use")
}

/// Who a tunnel's Hello says it is.
struct Who {
    device: String,
    machine: String,
    host: String,
    client: String,
}

fn run_tunnel(srv: Server, token: String, who: Who, opts: Options, stop: Arc<Stopper>, on_event: OnEvent) {
    let mut name = opts.name.clone().unwrap_or_else(|| opts.target.label.clone());
    let mut attempt = 0u32;
    // When a session that was live ended.
    let mut lost = None;
    let mut warned_non_local = false;
    let reason = loop {
        if stop.is_stopped() {
            break None;
        }
        on_event(Event::Connecting { server: srv.host.clone() });
        // A target away from localhost exposes a service elsewhere on the
        // machine's network: say so once in the log and event stream.
        if !warned_non_local {
            warned_non_local = true;
            if let Some(msg) = non_local_warning(&opts.target) {
                #[cfg(unix)]
                crate::diag::warn!("sharing non-localhost target", target = opts.target.addr);
                on_event(Event::Notice(msg));
            }
        }
        let end = match session(&srv, &token, &who, &name, &opts.target, &stop, &on_event) {
            Ok((end, issued)) => {
                if let Some(issued) = issued {
                    attempt = 0;
                    // Asking for the same name next time keeps the URL
                    // across reconnects and edge restarts.
                    name = issued;
                    lost = Some(Instant::now());
                }
                end
            }
            Err(e) => End::Lost(e.to_string()),
        };
        if stop.is_stopped() {
            break None;
        }
        let (reason, delay) = match end {
            End::Final(r) if still_closing(&r, lost) => ("the link's last connection is still closing".into(), backoff(attempt).max(Duration::from_secs(5))),
            End::Final(r) => break Some(r),
            End::Again(r) => (r, Duration::from_millis(200) + backoff(0)),
            End::Lost(r) => (r, backoff(attempt)),
        };
        attempt += 1;
        on_event(Event::Reconnecting { reason, delay });
        if stop.sleep(delay) {
            break None;
        }
    };
    match reason {
        Some(r) => on_event(Event::Ended { reason: r, error: true }),
        None => on_event(Event::Ended { reason: "stopped".into(), error: false }),
    }
}

struct Session {
    tls: Mutex<rustls::ClientConnection>,
    sock: TcpStream,
    streams: Mutex<HashMap<u32, Arc<Stream>>>,
    target: Target,
    on_event: OnEvent,
    /// Last time a "nothing is answering" notice went out.
    offline_notice: Mutex<Option<Instant>>,
    /// What the Hello carried, which an answer to `Challenge` is bound to.
    token: String,
    device: String,
    /// Where the extra connections dial.
    srv: Server,
    lanes: Lanes,
    stop: Arc<Stopper>,
}

/// The connections a session spreads stream bytes over when the edge allows
/// more than one (see `kiri_share_proto`, Lanes). Empty until `Welcome`, and
/// for edges that don't: then streams send `Data` on the first connection.
#[derive(Default)]
struct Lanes {
    list: Mutex<Vec<Arc<Lane>>>,
    /// Bytes a stream may have in flight; 0 until `Welcome`.
    window: AtomicU32,
    turn: AtomicUsize,
    /// Extra connections' sockets, shut down when the session ends.
    socks: Mutex<Vec<TcpStream>>,
    over: AtomicBool,
}

/// One connection's queue of `Chunk` frames, written by its own thread.
struct Lane {
    tx: mpsc::SyncSender<Vec<u8>>,
    queued: AtomicUsize,
}

/// Frames a lane's queue holds before a sender waits.
const LANE_QUEUE: usize = 64;

impl Lanes {
    fn window(&self) -> u32 {
        match self.window.load(Ordering::Acquire) {
            0 => proto::INITIAL_WINDOW,
            w => w,
        }
    }

    /// The lane with the least queued, or None when streams send `Data`.
    fn pick(&self) -> Option<Arc<Lane>> {
        let list = self.list.lock().unwrap_or_else(PoisonError::into_inner);
        if list.is_empty() {
            return None;
        }
        let start = self.turn.fetch_add(1, Ordering::Relaxed) % list.len();
        (0..list.len()).map(|i| &list[(start + i) % list.len()]).min_by_key(|l| l.queued.load(Ordering::Relaxed)).cloned()
    }

    fn end(&self) {
        self.over.store(true, Ordering::Release);
        self.list.lock().unwrap_or_else(PoisonError::into_inner).clear();
        for s in self.socks.lock().unwrap_or_else(PoisonError::into_inner).drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

impl Lane {
    /// Queues a frame; false if the lane's writer has stopped.
    fn send(&self, frame: Vec<u8>) -> bool {
        self.queued.fetch_add(frame.len(), Ordering::Relaxed);
        self.tx.send(frame).is_ok()
    }
}

/// Writes `bytes` to a TLS connection, whole.
fn write_all_tls(tls: &Mutex<rustls::ClientConnection>, sock: &TcpStream, mut bytes: &[u8]) -> io::Result<()> {
    let mut c = tls.lock().unwrap_or_else(PoisonError::into_inner);
    let mut sock = sock;
    while !bytes.is_empty() {
        let n = c.writer().write(bytes)?;
        bytes = &bytes[n..];
        while c.wants_write() {
            c.write_tls(&mut sock)?;
        }
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    Ok(())
}

const MAX_AUTH_HEAD: usize = 64 * 1024;
const AUTH_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const UNAUTH_RESPONSE: &[u8] = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Kiri Share\", charset=\"UTF-8\"\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 13\r\nConnection: close\r\n\r\nUnauthorized\n";
const BAD_REQ_RESPONSE: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\nConnection: close\r\n\r\nBad Request\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeState {
    Pending,
    Confirmed,
    Rejected,
}

struct Stream {
    to_local: mpsc::Sender<Option<Vec<u8>>>,
    credit: Mutex<u32>,
    cv: Condvar,
    reset: AtomicBool,
    local: Mutex<Option<Arc<TcpStream>>>,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    request: Mutex<Option<(String, String)>>,
    status: Mutex<u16>,
    upgrade_state: Mutex<UpgradeState>,
    upgrade_cv: Condvar,
}

impl Stream {
    fn kill(&self) {
        self.reset.store(true, Ordering::Release);
        self.cv.notify_all();
        {
            let mut st = self.upgrade_state.lock().unwrap_or_else(PoisonError::into_inner);
            if *st == UpgradeState::Pending {
                *st = UpgradeState::Rejected;
            }
            self.upgrade_cv.notify_all();
        }
        if let Some(s) = self.local.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    fn set_upgrade_state(&self, next: UpgradeState) {
        let mut st = self.upgrade_state.lock().unwrap_or_else(PoisonError::into_inner);
        if *st == UpgradeState::Pending {
            *st = next;
            self.upgrade_cv.notify_all();
        }
    }

    fn wait_upgrade(&self) -> UpgradeState {
        let g = self.upgrade_state.lock().unwrap_or_else(PoisonError::into_inner);
        let g = self
            .upgrade_cv
            .wait_while(g, |st| *st == UpgradeState::Pending && !self.reset.load(Ordering::Acquire))
            .unwrap_or_else(PoisonError::into_inner);
        if self.reset.load(Ordering::Acquire) && *g == UpgradeState::Pending {
            UpgradeState::Rejected
        } else {
            *g
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data(usize),
    DataCr,
    DataLf,
    TrailerLineStart,
    TrailerLine,
    TrailerLineLf,
    TrailerEndLf,
    Done,
}

struct ChunkTracker {
    state: ChunkState,
    line: Vec<u8>,
}

impl ChunkTracker {
    fn new() -> Self {
        Self { state: ChunkState::SizeLine, line: Vec::new() }
    }

    /// Consumes bytes from `input` belonging to a single HTTP/1.1 chunked body.
    /// Returns `(forward_len, finished)` where `forward_len <= input.len()` and
    /// `finished` is true once the terminating `0\r\n[trailers]\r\n` completes.
    fn scan(&mut self, input: &[u8]) -> Result<(usize, bool), ()> {
        let mut i = 0;
        while i < input.len() {
            match self.state {
                ChunkState::Done => return Ok((i, true)),
                ChunkState::Data(rem) => {
                    let take = rem.min(input.len() - i);
                    i += take;
                    if take == rem {
                        self.state = ChunkState::DataCr;
                    } else {
                        self.state = ChunkState::Data(rem - take);
                    }
                }
                ChunkState::SizeLine => {
                    let b = input[i];
                    i += 1;
                    self.line.push(b);
                    if self.line.len() > 1024 {
                        return Err(());
                    }
                    if b == b'\n' {
                        let Some(line) = self.line.strip_suffix(b"\r\n") else {
                            return Err(());
                        };
                        let s = std::str::from_utf8(line).map_err(|_| ())?;
                        let hex = s.split(';').next().unwrap_or("").trim_matches(|c: char| c == ' ' || c == '\t');
                        if hex.is_empty() || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                            return Err(());
                        }
                        let size = usize::from_str_radix(hex, 16).map_err(|_| ())?;
                        self.line.clear();
                        if size == 0 {
                            self.state = ChunkState::TrailerLineStart;
                        } else {
                            self.state = ChunkState::Data(size);
                        }
                    }
                }
                ChunkState::DataCr => {
                    if input[i] != b'\r' {
                        return Err(());
                    }
                    i += 1;
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    if input[i] != b'\n' {
                        return Err(());
                    }
                    i += 1;
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::TrailerLineStart => {
                    let b = input[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = ChunkState::TrailerEndLf;
                    } else if b == b'\n' {
                        return Err(());
                    } else {
                        self.state = ChunkState::TrailerLine;
                    }
                }
                ChunkState::TrailerEndLf => {
                    if input[i] != b'\n' {
                        return Err(());
                    }
                    i += 1;
                    self.state = ChunkState::Done;
                    return Ok((i, true));
                }
                ChunkState::TrailerLine => {
                    let b = input[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = ChunkState::TrailerLineLf;
                    } else if b == b'\n' {
                        return Err(());
                    }
                }
                ChunkState::TrailerLineLf => {
                    if input[i] != b'\n' {
                        return Err(());
                    }
                    i += 1;
                    self.state = ChunkState::TrailerLineStart;
                }
            }
        }
        Ok((i, self.state == ChunkState::Done))
    }
}

enum BodyMode {
    Fixed(u64),
    Chunked(ChunkTracker),
    Upgrade { initial_len: u64 },
}

enum RequestAuthVerdict {
    Authorized {
        method: String,
        path: String,
        rewritten_head: Vec<u8>,
        body_mode: BodyMode,
    },
    Unauthorized(Option<(String, String)>),
    BadRequest(String, String),
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn valid_header_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| !b.is_ascii_whitespace() && !b.is_ascii_control())
}

fn header_has_token(val: &[u8], token: &str) -> bool {
    let Ok(s) = std::str::from_utf8(val) else { return false };
    s.split(',').any(|part| part.trim_matches(|c: char| c == ' ' || c == '\t').eq_ignore_ascii_case(token))
}

fn split_crlf_lines(head: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut parts = head.split(|&b| b == b'\n').peekable();
    while let Some(raw) = parts.next() {
        let line = if parts.peek().is_some() {
            raw.strip_suffix(b"\r")?
        } else {
            raw
        };
        if line.is_empty() || line.contains(&b'\r') {
            return None;
        }
        out.push(line);
    }
    (!out.is_empty()).then_some(out)
}

fn inspect_authed_request(head: &[u8], auth: &ShareAuth) -> RequestAuthVerdict {
    let req_line = parse_request_line(head);
    let Some((method, path)) = req_line.clone() else {
        return RequestAuthVerdict::Unauthorized(req_line);
    };
    let Some(crlf_lines) = split_crlf_lines(head) else {
        return RequestAuthVerdict::Unauthorized(Some((method, path)));
    };
    let first_line = crlf_lines[0];
    let Ok(first_str) = std::str::from_utf8(first_line) else {
        return RequestAuthVerdict::Unauthorized(Some((method, path)));
    };
    let Some(version) = first_str.split(' ').nth(2) else {
        return RequestAuthVerdict::Unauthorized(Some((method, path)));
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return RequestAuthVerdict::Unauthorized(Some((method, path)));
    }

    let mut parsed_headers: Vec<(&[u8], &[u8])> = Vec::new();
    let mut auth_count = 0usize;
    let mut auth_val: Option<&str> = None;
    let mut cl_count = 0usize;
    let mut cl_val: Option<u64> = None;
    let mut cl_invalid = false;
    let mut te_count = 0usize;
    let mut te_invalid = false;
    let mut has_upgrade = false;
    let mut conn_upgrade = false;

    for &line in &crlf_lines[1..] {
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return RequestAuthVerdict::Unauthorized(Some((method, path)));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return RequestAuthVerdict::Unauthorized(Some((method, path)));
        };
        let (name, val) = (&line[..colon], &line[colon + 1..]);
        if !valid_header_name(name) {
            return RequestAuthVerdict::Unauthorized(Some((method, path)));
        }
        if name.eq_ignore_ascii_case(b"authorization") {
            auth_count += 1;
            auth_val = std::str::from_utf8(val).ok();
        } else if name.eq_ignore_ascii_case(b"content-length") {
            cl_count += 1;
            let trimmed = std::str::from_utf8(val).ok().map(|s| s.trim_matches(|c: char| c == ' ' || c == '\t')).unwrap_or("");
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                cl_invalid = true;
            } else if let Ok(n) = trimmed.parse::<u64>() {
                if let Some(prev) = cl_val && prev != n {
                    cl_invalid = true;
                }
                cl_val = Some(n);
            } else {
                cl_invalid = true;
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            te_count += 1;
            let trimmed = std::str::from_utf8(val).ok().map(|s| s.trim_matches(|c: char| c == ' ' || c == '\t')).unwrap_or("");
            if !trimmed.eq_ignore_ascii_case("chunked") {
                te_invalid = true;
            }
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            if val.iter().any(|&b| b != b' ' && b != b'\t') {
                has_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case(b"connection") && header_has_token(val, "upgrade") {
            conn_upgrade = true;
        }
        parsed_headers.push((name, line));
    }

    if auth_count != 1 || !auth_val.is_some_and(|v| auth.matches_header(v)) {
        return RequestAuthVerdict::Unauthorized(Some((method, path)));
    }
    if (cl_count > 0 && te_count > 0) || cl_count > 1 || te_count > 1 || cl_invalid || te_invalid {
        return RequestAuthVerdict::BadRequest(method, path);
    }

    let is_upgrade = has_upgrade && conn_upgrade;
    let body_mode = if is_upgrade {
        BodyMode::Upgrade { initial_len: cl_val.unwrap_or(0) }
    } else if te_count > 0 {
        BodyMode::Chunked(ChunkTracker::new())
    } else {
        BodyMode::Fixed(cl_val.unwrap_or(0))
    };

    let mut rewritten = Vec::with_capacity(head.len() + 32);
    rewritten.extend_from_slice(first_line);
    rewritten.extend_from_slice(b"\r\n");
    for (name, line) in parsed_headers {
        if name.eq_ignore_ascii_case(b"authorization") {
            continue;
        }
        if !is_upgrade && (name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive") || name.eq_ignore_ascii_case(b"proxy-connection")) {
            continue;
        }
        rewritten.extend_from_slice(line);
        rewritten.extend_from_slice(b"\r\n");
    }
    if !is_upgrade {
        rewritten.extend_from_slice(b"Connection: close\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");

    RequestAuthVerdict::Authorized { method, path, rewritten_head: rewritten, body_mode }
}

fn rewrite_response_head_close(head: &[u8]) -> Vec<u8> {
    let Some(lines) = split_crlf_lines(head) else {
        let mut out = Vec::with_capacity(head.len() + 4);
        out.extend_from_slice(head);
        out.extend_from_slice(b"\r\n\r\n");
        return out;
    };
    let mut out = Vec::with_capacity(head.len() + 32);
    out.extend_from_slice(lines[0]);
    out.extend_from_slice(b"\r\n");
    for &line in &lines[1..] {
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive") || name.eq_ignore_ascii_case(b"proxy-connection") {
                continue;
            }
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

impl Session {
    fn send(&self, m: Msg<'_>) -> io::Result<()> {
        let mut buf = Vec::new();
        m.encode(&mut buf);
        self.send_raw(&buf)
    }

    fn send_raw(&self, bytes: &[u8]) -> io::Result<()> {
        write_all_tls(&self.tls, &self.sock, bytes)
    }

    /// Ends the session so it reconnects: a lane that dropped may have lost
    /// chunks.
    fn lost_lane(&self) {
        if !self.lanes.over.load(Ordering::Acquire) {
            let _ = self.sock.shutdown(Shutdown::Both);
        }
    }

    /// Starts a writer thread for a lane that writes with `write`, and adds it.
    fn add_lane(self: &Arc<Self>, write: impl Fn(&[u8]) -> io::Result<()> + Send + 'static) {
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(LANE_QUEUE);
        let lane = Arc::new(Lane { tx, queued: AtomicUsize::new(0) });
        let (sess, me) = (self.clone(), lane.clone());
        let spawned = std::thread::Builder::new().name("share-lane-out".into()).spawn(move || {
            while let Ok(f) = rx.recv() {
                let r = write(&f);
                me.queued.fetch_sub(f.len(), Ordering::Relaxed);
                if r.is_err() {
                    sess.lost_lane();
                    break;
                }
            }
        });
        if spawned.is_ok() && !self.lanes.over.load(Ordering::Acquire) {
            self.lanes.list.lock().unwrap_or_else(PoisonError::into_inner).push(lane);
        }
    }

    /// After a `Welcome` that allows lanes: the first connection becomes a
    /// lane too, and each extra one dials and joins on its own thread.
    fn start_lanes(self: &Arc<Self>, extra: u32, key: &str) {
        let me = Arc::downgrade(self);
        self.add_lane(move |b| match me.upgrade() {
            Some(s) => s.send_raw(b),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        });
        for _ in 0..extra {
            let (sess, key) = (self.clone(), key.to_owned());
            let _ = std::thread::Builder::new().name("share-lane".into()).spawn(move || sess.run_lane(&key));
        }
    }

    /// One extra connection: join, then answer pings until it or the
    /// session ends. One the edge refuses is simply not used.
    fn run_lane(self: Arc<Self>, key: &str) {
        let Ok((sock, conn)) = dial(&self.srv, proto::ALPN) else { return };
        let (Ok(mut reader), Ok(keep)) = (sock.try_clone(), sock.try_clone()) else { return };
        if self.lanes.over.load(Ordering::Acquire) {
            return;
        }
        self.lanes.socks.lock().unwrap_or_else(PoisonError::into_inner).push(keep);
        let _ = reader.set_read_timeout(Some(IDLE));
        let conn = Arc::new((Mutex::new(conn), sock));
        let mut join = Vec::new();
        Msg::Join { key }.encode(&mut join);
        if write_all_tls(&conn.0, &conn.1, &join).is_err() {
            return;
        }
        let mut joined = false;
        let mut raw = vec![0u8; 16 * 1024];
        let mut plain: Vec<u8> = Vec::new();
        loop {
            let n = match reader.read(&mut raw) {
                Ok(n) if n > 0 => n,
                _ => break,
            };
            {
                let mut c = conn.0.lock().unwrap_or_else(PoisonError::into_inner);
                let mut input = &raw[..n];
                while !input.is_empty() {
                    if c.read_tls(&mut input).is_err() || c.process_new_packets().is_err() {
                        drop(c);
                        return self.lane_gone(joined);
                    }
                    if let Err(e) = c.reader().read_to_end(&mut plain)
                        && e.kind() != io::ErrorKind::WouldBlock
                    {
                        drop(c);
                        return self.lane_gone(joined);
                    }
                }
            }
            let mut pos = 0;
            while plain.len() - pos >= 4 {
                let Ok(len) = proto::frame_len(plain[pos..pos + 4].try_into().unwrap()) else { return self.lane_gone(joined) };
                if plain.len() - pos < len {
                    break;
                }
                match proto::decode(&plain[pos..pos + len]) {
                    Ok(Msg::Joined) if !joined => {
                        joined = true;
                        let c = conn.clone();
                        self.add_lane(move |b| write_all_tls(&c.0, &c.1, b));
                    }
                    Ok(Msg::Ping(v)) => {
                        let mut pong = Vec::new();
                        Msg::Pong(v).encode(&mut pong);
                        if write_all_tls(&conn.0, &conn.1, &pong).is_err() {
                            return self.lane_gone(joined);
                        }
                    }
                    // Refused: not this time. Goodbye: the session hears it too.
                    Ok(Msg::Refused(_) | Msg::Goodbye { .. }) => return,
                    _ => {}
                }
                pos += len;
            }
            plain.drain(..pos);
        }
        self.lane_gone(joined);
    }

    fn lane_gone(&self, joined: bool) {
        if joined {
            self.lost_lane();
        }
    }

    fn end_all(&self) {
        self.lanes.end();
        for (_, s) in self.streams.lock().unwrap_or_else(PoisonError::into_inner).drain() {
            s.kill();
            let _ = s.to_local.send(None);
        }
    }

    fn reset_all_streams(&self) {
        let drained: Vec<(u32, Arc<Stream>)> = self
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .collect();
        for (id, s) in drained {
            s.kill();
            let _ = s.to_local.send(None);
            let _ = self.send(Msg::Reset { stream: id });
        }
    }

    /// Handles one frame; `Some` ends the session.
    fn handle(self: &Arc<Self>, frame: &[u8], welcomed: &mut Option<String>) -> Option<End> {
        let m = match proto::decode(frame) {
            Ok(m) => m,
            Err(e) => return Some(End::Lost(format!("bad frame from the edge: {e}"))),
        };
        match m {
            Msg::Welcome(w) => {
                *welcomed = Some(issued_name(w.url));
                // We set FEATURE_WINDOW, so the window holds with or
                // without lanes; the edge grants credit by it.
                self.lanes.window.store(w.send_window(), Ordering::Release);
                if w.lanes > 0 && !w.lane_key.is_empty() {
                    self.start_lanes(w.lanes.min(15), w.lane_key);
                }
                let domains = w.domains.split(',').map(str::trim).filter(|d| !d.is_empty()).map(str::to_owned).collect();
                (self.on_event)(Event::Live { url: w.url.to_owned(), rate: w.rate, remaining: w.remaining, warning: w.warning, domains });
            }
            Msg::Refused(r) => return Some(End::Final(r.to_owned())),
            Msg::Open { stream, .. } => self.open(stream),
            Msg::Data { stream, data } => {
                let s = self.streams.lock().unwrap_or_else(PoisonError::into_inner).get(&stream).cloned();
                if let Some(s) = s {
                    s.bytes_in.fetch_add(data.len() as u64, Ordering::Relaxed);
                    if s.to_local.send(Some(data.to_vec())).is_err() {
                        self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&stream);
                        s.kill();
                        let _ = self.send(Msg::Reset { stream });
                    }
                }
            }
            Msg::Window { stream, credit } => {
                if let Some(s) = self.streams.lock().unwrap_or_else(PoisonError::into_inner).get(&stream) {
                    let mut c = s.credit.lock().unwrap_or_else(PoisonError::into_inner);
                    *c = c.saturating_add(credit).min(self.lanes.window());
                    s.cv.notify_all();
                }
            }
            Msg::Close { stream } => {
                if let Some(s) = self.streams.lock().unwrap_or_else(PoisonError::into_inner).get(&stream) {
                    let _ = s.to_local.send(None);
                }
            }
            Msg::Reset { stream } => {
                if let Some(s) = self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&stream) {
                    s.kill();
                    let _ = s.to_local.send(None);
                }
            }
            Msg::Ping(v) => {
                if let Err(e) = self.send(Msg::Pong(v)) {
                    return Some(End::Lost(e.to_string()));
                }
            }
            Msg::Pong(_) => {}
            Msg::Notice(n) => (self.on_event)(Event::Notice(n.to_owned())),
            Msg::Goodbye { reconnect: true, reason } => return Some(End::Again(reason.to_owned())),
            Msg::Goodbye { reconnect: false, reason } => return Some(End::Final(reason.to_owned())),
            Msg::Challenge { nonce } => {
                // Only sent to clients that offered an answer; one without a
                // key replies with an empty one rather than stall the edge.
                let (key, mac) = match build_key() {
                    Some((id, key)) => (id, proto::attest::proof(&key, &nonce, &self.token, &self.device)),
                    None => ("", [0; proto::attest::MAC_LEN]),
                };
                if let Err(e) = self.send(Msg::Attest { key, mac }) {
                    return Some(End::Lost(e.to_string()));
                }
            }
            Msg::Joined => {}
            Msg::Hello(_) | Msg::Attest { .. } | Msg::Join { .. } | Msg::Chunk { .. } => return Some(End::Lost("unexpected frame from the edge".into())),
        }
        None
    }

    /// A visitor connected: register the stream at once (data may follow
    /// before the local connection is up), then connect on its own thread.
    fn open(self: &Arc<Self>, id: u32) {
        let (tx, rx) = mpsc::channel();
        let stream = Arc::new(Stream {
            to_local: tx,
            credit: Mutex::new(self.lanes.window()),
            cv: Condvar::new(),
            reset: AtomicBool::new(false),
            local: Mutex::new(None),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            request: Mutex::new(None),
            status: Mutex::new(0),
            upgrade_state: Mutex::new(UpgradeState::Pending),
            upgrade_cv: Condvar::new(),
        });
        self.streams.lock().unwrap_or_else(PoisonError::into_inner).insert(id, stream.clone());
        let sess = self.clone();
        let spawned = std::thread::Builder::new().name("share-stream".into()).spawn(move || sess.carry(id, stream, rx));
        if spawned.is_err() {
            self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
            let _ = self.send(Msg::Reset { stream: id });
        }
    }

    fn connect_local(&self) -> io::Result<TcpStream> {
        let mut last = io::Error::other("no address");
        for addr in self.target.addr.to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, LOCAL_CONNECT_TIMEOUT) {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn send_edge_bytes(&self, id: u32, stream: &Stream, seq: &mut u32, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            let allow = {
                let mut c = stream.credit.lock().unwrap_or_else(PoisonError::into_inner);
                while *c == 0 && !stream.reset.load(Ordering::Acquire) {
                    c = stream.cv.wait(c).unwrap_or_else(PoisonError::into_inner);
                }
                if stream.reset.load(Ordering::Acquire) {
                    return false;
                }
                (*c as usize).min(proto::MAX_CHUNK).min(bytes.len())
            };
            let chunk = &bytes[..allow];
            {
                let mut c = stream.credit.lock().unwrap_or_else(PoisonError::into_inner);
                *c = c.saturating_sub(allow as u32);
            }
            let sent = match self.lanes.pick() {
                Some(lane) => {
                    let mut frame = Vec::with_capacity(proto::CHUNK_HEADER + allow);
                    frame.extend_from_slice(&proto::chunk_header(id, *seq, false, allow));
                    frame.extend_from_slice(chunk);
                    *seq = seq.wrapping_add(1);
                    lane.send(frame)
                }
                None => {
                    let mut frame = Vec::with_capacity(proto::HEADER + 4 + allow);
                    frame.extend_from_slice(&proto::data_header(id, allow));
                    frame.extend_from_slice(chunk);
                    self.send_raw(&frame).is_ok()
                }
            };
            if !sent {
                return false;
            }
            stream.bytes_out.fetch_add(allow as u64, Ordering::Relaxed);
            bytes = &bytes[allow..];
        }
        true
    }

    fn send_edge_close(&self, id: u32, seq: u32) {
        match self.lanes.pick() {
            Some(lane) => {
                lane.send(proto::chunk_header(id, seq, true, 0).to_vec());
            }
            None => {
                let _ = self.send(Msg::Close { stream: id });
            }
        }
    }

    fn notify_offline(&self, e: &io::Error) {
        let mut last = self.offline_notice.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
            *last = Some(Instant::now());
            (self.on_event)(Event::Notice(format!("nothing is answering on {} ({e})", self.target.addr)));
        }
    }

    /// Runs one stream: this thread carries local → edge; a second carries
    /// edge → local.
    fn carry(self: Arc<Self>, id: u32, stream: Arc<Stream>, rx: mpsc::Receiver<Option<Vec<u8>>>) {
        let started = Instant::now();
        let at = SystemTime::now();
        if let Some(auth) = self.stop.current_auth() {
            self.carry_authed(id, stream, rx, &auth, started, at);
            return;
        }
        let local = match self.connect_local() {
            Ok(s) => s,
            Err(e) => {
                self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                let _ = self.send(Msg::Reset { stream: id });
                // The request line has usually arrived by now; log it as unanswered.
                if let Ok(Some(first)) = rx.recv_timeout(Duration::from_millis(200))
                    && let Some((method, path)) = parse_request_line(&first)
                {
                    (self.on_event)(Event::Request(Request { method, path, status: 0, ms: started.elapsed().as_millis() as u64, bytes_in: first.len() as u64, bytes_out: 0, at }));
                }
                self.notify_offline(&e);
                return;
            }
        };
        let _ = local.set_nodelay(true);
        // Share one socket via Arc instead of TcpStream::try_clone(): on Windows,
        // WSADuplicateSocketW immediately after connect_timeout() can return a
        // handle whose shutdown()/getpeername() fails with WSAENOTCONN (10057).
        let local = Arc::new(local);
        *stream.local.lock().unwrap_or_else(PoisonError::into_inner) = Some(local.clone());
        if stream.reset.load(Ordering::Acquire) {
            let _ = local.shutdown(Shutdown::Both);
        }

        let sess = self.clone();
        let st = stream.clone();
        let writer_sock = local.clone();
        let writer = std::thread::Builder::new().name("share-stream-in".into()).spawn(move || sess.to_local(id, st, rx, writer_sock));

        let mut reader: &TcpStream = &local;
        let mut buf = vec![0u8; proto::MAX_CHUNK];
        let mut first = true;
        // Over lanes, bytes go as numbered chunks on whichever lane is least busy.
        let mut seq = 0u32;
        loop {
            let allow = {
                let mut c = stream.credit.lock().unwrap_or_else(PoisonError::into_inner);
                while *c == 0 && !stream.reset.load(Ordering::Acquire) {
                    c = stream.cv.wait(c).unwrap_or_else(PoisonError::into_inner);
                }
                if stream.reset.load(Ordering::Acquire) {
                    break;
                }
                (*c as usize).min(proto::MAX_CHUNK)
            };
            let n = match reader.read(&mut buf[..allow]) {
                Ok(0) => {
                    if !stream.reset.load(Ordering::Acquire) {
                        self.send_edge_close(id, seq);
                    }
                    break;
                }
                Ok(n) => n,
                Err(_) => {
                    if !stream.reset.swap(true, Ordering::AcqRel) {
                        self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                        let _ = self.send(Msg::Reset { stream: id });
                    }
                    break;
                }
            };
            if first {
                first = false;
                if let Some(code) = parse_status_line(&buf[..n]) {
                    *stream.status.lock().unwrap_or_else(PoisonError::into_inner) = code;
                }
            }
            {
                let mut c = stream.credit.lock().unwrap_or_else(PoisonError::into_inner);
                *c = c.saturating_sub(n as u32);
            }
            let sent = match self.lanes.pick() {
                Some(lane) => {
                    let mut frame = Vec::with_capacity(proto::CHUNK_HEADER + n);
                    frame.extend_from_slice(&proto::chunk_header(id, seq, false, n));
                    frame.extend_from_slice(&buf[..n]);
                    seq = seq.wrapping_add(1);
                    lane.send(frame)
                }
                None => {
                    let mut frame = Vec::with_capacity(proto::HEADER + 4 + n);
                    frame.extend_from_slice(&proto::data_header(id, n));
                    frame.extend_from_slice(&buf[..n]);
                    self.send_raw(&frame).is_ok()
                }
            };
            if !sent {
                stream.kill();
                break;
            }
            stream.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = stream.to_local.send(None);
        if let Ok(w) = writer {
            let _ = w.join();
        }
        *stream.local.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        let request = stream.request.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some((method, path)) = request {
            (self.on_event)(Event::Request(Request {
                method,
                path,
                status: *stream.status.lock().unwrap_or_else(PoisonError::into_inner),
                ms: started.elapsed().as_millis() as u64,
                bytes_in: stream.bytes_in.load(Ordering::Relaxed),
                bytes_out: stream.bytes_out.load(Ordering::Relaxed),
                at,
            }));
        }
    }

    /// Reads the HTTP request head and enforces Basic Auth BEFORE connecting
    /// to `self.target.addr`, so unauthenticated visitors never touch the local
    /// service.
    fn carry_authed(self: Arc<Self>, id: u32, stream: Arc<Stream>, rx: mpsc::Receiver<Option<Vec<u8>>>, auth: &ShareAuth, started: Instant, at: SystemTime) {
        let mut req_buf: Vec<u8> = Vec::new();
        let deadline = Instant::now() + AUTH_HEAD_TIMEOUT;
        let split = loop {
            if stream.reset.load(Ordering::Acquire) {
                self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                return;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break None;
            }
            match rx.recv_timeout(rem) {
                Ok(Some(chunk)) => {
                    req_buf.extend_from_slice(&chunk);
                    if let Some(pos) = find_header_end(&req_buf) {
                        if pos <= MAX_AUTH_HEAD {
                            break Some(pos);
                        }
                        break None;
                    }
                    if req_buf.len() > MAX_AUTH_HEAD {
                        break None;
                    }
                }
                Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) | Err(mpsc::RecvTimeoutError::Timeout) => {
                    break None;
                }
            }
        };

        let reject_unauthed = |req_line: Option<(String, String)>| {
            self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
            if !stream.reset.load(Ordering::Acquire) {
                let mut seq = 0u32;
                if self.send_edge_bytes(id, &stream, &mut seq, UNAUTH_RESPONSE) {
                    self.send_edge_close(id, seq);
                }
            }
            if let Some((method, path)) = req_line {
                (self.on_event)(Event::Request(Request {
                    method,
                    path,
                    status: 401,
                    ms: started.elapsed().as_millis() as u64,
                    bytes_in: stream.bytes_in.load(Ordering::Relaxed),
                    bytes_out: UNAUTH_RESPONSE.len() as u64,
                    at,
                }));
            }
        };

        let Some(pos) = split else {
            if !req_buf.is_empty() {
                reject_unauthed(parse_request_line(&req_buf));
            } else {
                self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
            }
            return;
        };

        let (head, rest) = (&req_buf[..pos], req_buf[pos + 4..].to_vec());
        let (method, path, rewritten_head, body_mode) = match inspect_authed_request(head, auth) {
            RequestAuthVerdict::Authorized { method, path, rewritten_head, body_mode } => (method, path, rewritten_head, body_mode),
            RequestAuthVerdict::Unauthorized(req_line) => {
                reject_unauthed(req_line);
                return;
            }
            RequestAuthVerdict::BadRequest(method, path) => {
                self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                if !stream.reset.load(Ordering::Acquire) {
                    let mut seq = 0u32;
                    if self.send_edge_bytes(id, &stream, &mut seq, BAD_REQ_RESPONSE) {
                        self.send_edge_close(id, seq);
                    }
                }
                (self.on_event)(Event::Request(Request {
                    method,
                    path,
                    status: 400,
                    ms: started.elapsed().as_millis() as u64,
                    bytes_in: stream.bytes_in.load(Ordering::Relaxed),
                    bytes_out: BAD_REQ_RESPONSE.len() as u64,
                    at,
                }));
                return;
            }
        };

        let local = match self.connect_local() {
            Ok(s) => s,
            Err(e) => {
                self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                let _ = self.send(Msg::Reset { stream: id });
                (self.on_event)(Event::Request(Request {
                    method,
                    path,
                    status: 0,
                    ms: started.elapsed().as_millis() as u64,
                    bytes_in: stream.bytes_in.load(Ordering::Relaxed),
                    bytes_out: 0,
                    at,
                }));
                self.notify_offline(&e);
                return;
            }
        };
        let _ = local.set_nodelay(true);
        let local = Arc::new(local);
        *stream.local.lock().unwrap_or_else(PoisonError::into_inner) = Some(local.clone());
        *stream.request.lock().unwrap_or_else(PoisonError::into_inner) = Some((method, path));
        if stream.reset.load(Ordering::Acquire) {
            let _ = local.shutdown(Shutdown::Both);
        }

        let initial_consumed = req_buf.len() as u32;
        let sess = self.clone();
        let st = stream.clone();
        let writer_sock = local.clone();
        let writer = std::thread::Builder::new()
            .name("share-stream-in".into())
            .spawn(move || sess.to_local_authed(id, st, rx, writer_sock, rewritten_head, rest, body_mode, initial_consumed));

        let mut reader: &TcpStream = &local;
        let mut resp_buf: Vec<u8> = Vec::new();
        let mut header_done = false;
        let mut buf = vec![0u8; proto::MAX_CHUNK];
        let mut seq = 0u32;

        while !header_done {
            if stream.reset.load(Ordering::Acquire) {
                break;
            }
            let n = match reader.read(&mut buf) {
                Ok(0) => {
                    stream.set_upgrade_state(UpgradeState::Rejected);
                    if !resp_buf.is_empty() {
                        if let Some(code) = parse_status_line(&resp_buf) {
                            *stream.status.lock().unwrap_or_else(PoisonError::into_inner) = code;
                        }
                        if !self.send_edge_bytes(id, &stream, &mut seq, &resp_buf) {
                            stream.kill();
                        }
                    }
                    if !stream.reset.load(Ordering::Acquire) {
                        self.send_edge_close(id, seq);
                    }
                    let _ = stream.to_local.send(None);
                    if let Ok(w) = writer {
                        let _ = w.join();
                    }
                    *stream.local.lock().unwrap_or_else(PoisonError::into_inner) = None;
                    self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                    if let Some((method, path)) = stream.request.lock().unwrap_or_else(PoisonError::into_inner).take() {
                        (self.on_event)(Event::Request(Request {
                            method,
                            path,
                            status: *stream.status.lock().unwrap_or_else(PoisonError::into_inner),
                            ms: started.elapsed().as_millis() as u64,
                            bytes_in: stream.bytes_in.load(Ordering::Relaxed),
                            bytes_out: stream.bytes_out.load(Ordering::Relaxed),
                            at,
                        }));
                    }
                    return;
                }
                Ok(n) => n,
                Err(_) => {
                    stream.set_upgrade_state(UpgradeState::Rejected);
                    if !stream.reset.swap(true, Ordering::AcqRel) {
                        self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                        let _ = self.send(Msg::Reset { stream: id });
                    }
                    let _ = stream.to_local.send(None);
                    if let Ok(w) = writer {
                        let _ = w.join();
                    }
                    *stream.local.lock().unwrap_or_else(PoisonError::into_inner) = None;
                    if let Some((method, path)) = stream.request.lock().unwrap_or_else(PoisonError::into_inner).take() {
                        (self.on_event)(Event::Request(Request {
                            method,
                            path,
                            status: *stream.status.lock().unwrap_or_else(PoisonError::into_inner),
                            ms: started.elapsed().as_millis() as u64,
                            bytes_in: stream.bytes_in.load(Ordering::Relaxed),
                            bytes_out: stream.bytes_out.load(Ordering::Relaxed),
                            at,
                        }));
                    }
                    return;
                }
            };
            resp_buf.extend_from_slice(&buf[..n]);
            while let Some(pos) = find_header_end(&resp_buf) {
                let code = parse_status_line(&resp_buf[..pos]);
                if matches!(code, Some(100 | 102..=199)) {
                    let end = pos + 4;
                    if !self.send_edge_bytes(id, &stream, &mut seq, &resp_buf[..end]) {
                        stream.kill();
                        header_done = true;
                        break;
                    }
                    resp_buf.drain(..end);
                    continue;
                }
                if let Some(c) = code {
                    *stream.status.lock().unwrap_or_else(PoisonError::into_inner) = c;
                }
                if code == Some(101) {
                    stream.set_upgrade_state(UpgradeState::Confirmed);
                    if !self.send_edge_bytes(id, &stream, &mut seq, &resp_buf) {
                        stream.kill();
                    }
                } else {
                    stream.set_upgrade_state(UpgradeState::Rejected);
                    let mut out = if code.is_some() {
                        rewrite_response_head_close(&resp_buf[..pos])
                    } else {
                        let mut v = resp_buf[..pos].to_vec();
                        v.extend_from_slice(b"\r\n\r\n");
                        v
                    };
                    out.extend_from_slice(&resp_buf[pos + 4..]);
                    if !self.send_edge_bytes(id, &stream, &mut seq, &out) {
                        stream.kill();
                    }
                }
                resp_buf.clear();
                header_done = true;
                break;
            }
            if !header_done && resp_buf.len() > MAX_AUTH_HEAD {
                stream.set_upgrade_state(UpgradeState::Rejected);
                if let Some(code) = parse_status_line(&resp_buf) {
                    *stream.status.lock().unwrap_or_else(PoisonError::into_inner) = code;
                }
                if !self.send_edge_bytes(id, &stream, &mut seq, &resp_buf) {
                    stream.kill();
                }
                resp_buf.clear();
                header_done = true;
            }
        }

        stream.set_upgrade_state(UpgradeState::Rejected);
        loop {
            if stream.reset.load(Ordering::Acquire) {
                break;
            }
            let allow = {
                let mut c = stream.credit.lock().unwrap_or_else(PoisonError::into_inner);
                while *c == 0 && !stream.reset.load(Ordering::Acquire) {
                    c = stream.cv.wait(c).unwrap_or_else(PoisonError::into_inner);
                }
                if stream.reset.load(Ordering::Acquire) {
                    break;
                }
                (*c as usize).min(proto::MAX_CHUNK)
            };
            let n = match reader.read(&mut buf[..allow]) {
                Ok(0) => {
                    if !stream.reset.load(Ordering::Acquire) {
                        self.send_edge_close(id, seq);
                    }
                    break;
                }
                Ok(n) => n,
                Err(_) => {
                    if !stream.reset.swap(true, Ordering::AcqRel) {
                        self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                        let _ = self.send(Msg::Reset { stream: id });
                    }
                    break;
                }
            };
            if !self.send_edge_bytes(id, &stream, &mut seq, &buf[..n]) {
                stream.kill();
                break;
            }
        }

        let _ = stream.to_local.send(None);
        if let Ok(w) = writer {
            let _ = w.join();
        }
        *stream.local.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        let request = stream.request.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some((method, path)) = request {
            (self.on_event)(Event::Request(Request {
                method,
                path,
                status: *stream.status.lock().unwrap_or_else(PoisonError::into_inner),
                ms: started.elapsed().as_millis() as u64,
                bytes_in: stream.bytes_in.load(Ordering::Relaxed),
                bytes_out: stream.bytes_out.load(Ordering::Relaxed),
                at,
            }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn to_local_authed(
        &self,
        id: u32,
        stream: Arc<Stream>,
        rx: mpsc::Receiver<Option<Vec<u8>>>,
        local: Arc<TcpStream>,
        rewritten_head: Vec<u8>,
        rest: Vec<u8>,
        mut body_mode: BodyMode,
        initial_consumed: u32,
    ) {
        let mut writer: &TcpStream = &local;
        let write_or_reset = |sock: &mut &TcpStream, bytes: &[u8]| -> bool {
            if bytes.is_empty() {
                return true;
            }
            if sock.write_all(bytes).is_err() {
                if !stream.reset.swap(true, Ordering::AcqRel) {
                    self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                    let _ = self.send(Msg::Reset { stream: id });
                }
                stream.kill();
                return false;
            }
            true
        };

        if !write_or_reset(&mut writer, &rewritten_head) {
            return;
        }

        let mut unacked = initial_consumed;
        while unacked >= proto::INITIAL_WINDOW / 4 {
            let grant = (proto::INITIAL_WINDOW / 4).min(unacked);
            if self.send(Msg::Window { stream: id, credit: grant }).is_err() {
                return;
            }
            unacked -= grant;
        }

        let mut done_writing = false;
        let mut raw_passthrough = false;

        let mut handle_slice = |slice: &[u8], sock: &mut &TcpStream| -> bool {
            if done_writing {
                if !slice.is_empty() {
                    // Any second HTTP request arriving after Connection: close is dropped
                    // without reaching local; signal EOF on local's read side.
                    let _ = sock.shutdown(Shutdown::Write);
                }
                return true;
            }
            if raw_passthrough {
                return write_or_reset(sock, slice);
            }
            match &mut body_mode {
                BodyMode::Fixed(rem) => {
                    let take = (*rem).min(slice.len() as u64) as usize;
                    if !write_or_reset(sock, &slice[..take]) {
                        return false;
                    }
                    *rem -= take as u64;
                    if *rem == 0 {
                        done_writing = true;
                        if take < slice.len() {
                            // Never forward pipelined post-request bytes when auth + Connection: close are active.
                            let _ = sock.shutdown(Shutdown::Write);
                        }
                    }
                }
                BodyMode::Chunked(tracker) => match tracker.scan(slice) {
                    Ok((take, finished)) => {
                        if !write_or_reset(sock, &slice[..take]) {
                            return false;
                        }
                        if finished {
                            done_writing = true;
                            if take < slice.len() {
                                let _ = sock.shutdown(Shutdown::Write);
                            }
                        }
                    }
                    Err(()) => {
                        done_writing = true;
                        let _ = sock.shutdown(Shutdown::Write);
                    }
                },
                BodyMode::Upgrade { initial_len } => {
                    let take = (*initial_len).min(slice.len() as u64) as usize;
                    if !write_or_reset(sock, &slice[..take]) {
                        return false;
                    }
                    *initial_len -= take as u64;
                    if *initial_len == 0 {
                        match stream.wait_upgrade() {
                            UpgradeState::Confirmed => {
                                raw_passthrough = true;
                                if !write_or_reset(sock, &slice[take..]) {
                                    return false;
                                }
                            }
                            UpgradeState::Rejected | UpgradeState::Pending => {
                                done_writing = true;
                                if take < slice.len() {
                                    let _ = sock.shutdown(Shutdown::Write);
                                }
                            }
                        }
                    }
                }
            }
            true
        };

        if !handle_slice(&rest, &mut writer) {
            return;
        }

        while let Ok(msg) = rx.recv() {
            let Some(data) = msg else {
                let _ = local.shutdown(Shutdown::Write);
                break;
            };
            if !handle_slice(&data, &mut writer) {
                break;
            }
            unacked = unacked.saturating_add(data.len() as u32);
            if unacked >= proto::INITIAL_WINDOW / 4 {
                if self.send(Msg::Window { stream: id, credit: unacked }).is_err() {
                    break;
                }
                unacked = 0;
            }
        }
    }

    /// Edge → local service, returning window credit as data is written.
    fn to_local(&self, id: u32, stream: Arc<Stream>, rx: mpsc::Receiver<Option<Vec<u8>>>, local: Arc<TcpStream>) {
        let mut writer: &TcpStream = &local;
        let mut unacked = 0u32;
        let mut first = true;
        while let Ok(msg) = rx.recv() {
            let Some(data) = msg else {
                let _ = local.shutdown(Shutdown::Write);
                break;
            };
            if first {
                first = false;
                *stream.request.lock().unwrap_or_else(PoisonError::into_inner) = parse_request_line(&data);
            }
            if writer.write_all(&data).is_err() {
                if !stream.reset.swap(true, Ordering::AcqRel) {
                    self.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
                    let _ = self.send(Msg::Reset { stream: id });
                }
                stream.kill();
                break;
            }
            unacked += data.len() as u32;
            if unacked >= proto::INITIAL_WINDOW / 4 {
                if self.send(Msg::Window { stream: id, credit: unacked }).is_err() {
                    break;
                }
                unacked = 0;
            }
        }
    }
}

/// The tunnel name in a Welcome URL: the first label of its host.
fn issued_name(url: &str) -> String {
    url.trim_start_matches("https://").split(['.', ':', '/']).next().unwrap_or("").to_owned()
}

/// One connection to the edge, until it ends. Returns how it ended and,
/// if the edge welcomed the tunnel, the name it issued.
fn session(srv: &Server, token: &str, who: &Who, name: &str, target: &Target, stop: &Arc<Stopper>, on_event: &OnEvent) -> io::Result<(End, Option<String>)> {
    let (sock, conn) = dial(srv, proto::ALPN)?;
    if conn.alpn_protocol() != Some(proto::ALPN) {
        return Ok((End::Final(format!("{} isn't a Kiri Share server", srv.host)), None));
    }
    let mut reader = sock.try_clone()?;
    reader.set_read_timeout(Some(IDLE))?;
    *stop.sock.lock().unwrap_or_else(PoisonError::into_inner) = Some(sock.try_clone()?);
    if stop.is_stopped() {
        let _ = sock.shutdown(Shutdown::Both);
    }
    let sess = Arc::new(Session {
        tls: Mutex::new(conn),
        sock,
        streams: Mutex::new(HashMap::new()),
        target: target.clone(),
        on_event: on_event.clone(),
        offline_notice: Mutex::new(None),
        token: token.to_owned(),
        device: who.device.clone(),
        srv: srv.clone(),
        lanes: Lanes::default(),
        stop: stop.clone(),
    });
    *stop.active.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&sess));
    let features = proto::FEATURE_LANES | proto::FEATURE_WINDOW | if build_key().is_some() { proto::FEATURE_ATTEST } else { 0 };
    sess.send(Msg::Hello(proto::Hello {
        protocol: proto::PROTOCOL,
        token,
        device: &who.device,
        name,
        target: &target.display,
        client: &who.client,
        features,
        machine: &who.machine,
        host: &who.host,
    }))?;

    let mut welcomed = None;
    let end = read_loop(&sess, &mut reader, &mut welcomed);
    *stop.active.lock().unwrap_or_else(PoisonError::into_inner) = None;
    sess.end_all();
    let _ = sess.sock.shutdown(Shutdown::Both);
    *stop.sock.lock().unwrap_or_else(PoisonError::into_inner) = None;
    Ok((end, welcomed))
}

fn read_loop(sess: &Arc<Session>, reader: &mut TcpStream, welcomed: &mut Option<String>) -> End {
    let mut raw = vec![0u8; 32 * 1024];
    let mut plain: Vec<u8> = Vec::new();
    loop {
        let n = match reader.read(&mut raw) {
            Ok(0) => return End::Lost("the edge closed the connection".into()),
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return End::Lost("the edge stopped answering".into()),
            Err(e) => return End::Lost(e.to_string()),
        };
        let mut closed = false;
        {
            let mut c = sess.tls.lock().unwrap_or_else(PoisonError::into_inner);
            let mut input = &raw[..n];
            while !input.is_empty() {
                if let Err(e) = c.read_tls(&mut input) {
                    return End::Lost(e.to_string());
                }
                if let Err(e) = c.process_new_packets() {
                    return End::Lost(format!("TLS: {e}"));
                }
                match c.reader().read_to_end(&mut plain) {
                    Ok(_) => closed = true,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return End::Lost(e.to_string()),
                }
            }
            let mut sock = &sess.sock;
            while c.wants_write() {
                if c.write_tls(&mut sock).is_err() {
                    break;
                }
            }
        }
        let mut pos = 0;
        while plain.len() - pos >= 4 {
            let len = match proto::frame_len(plain[pos..pos + 4].try_into().unwrap()) {
                Ok(l) => l,
                Err(e) => return End::Lost(format!("bad frame from the edge: {e}")),
            };
            if plain.len() - pos < len {
                break;
            }
            if let Some(end) = sess.handle(&plain[pos..pos + len], welcomed) {
                return end;
            }
            pos += len;
        }
        plain.drain(..pos);
        if plain.capacity() > 256 * 1024 && plain.len() < 64 * 1024 {
            plain.shrink_to(64 * 1024);
        }
        if closed {
            return End::Lost("the edge closed the connection".into());
        }
    }
}

// ---------------------------------------------------------------- the CLI

const USAGE: &str = "\
usage: kiri share PORT | HOST:PORT | CONTAINER [NAME | --name NAME] [--auth USER:PASS|PASSCODE] [--no-reserve] [--json]
       kiri share CONTAINER | PORT --FLAG [OPTIONS] [--json]   share on a way a plugin adds
       kiri share reserve NAME     ask to keep NAME.runkiri.cloud for yourself
       kiri share names            your reserved names, and requests waiting for review
       kiri share release NAME     give a reserved name up, or withdraw a request
       kiri share login [--dev LOGIN]
       kiri share logout
       kiri share status [--json]

`kiri 3000` shares port 3000 at a random address; `kiri 3000 myapp` (or
--name myapp) at myapp.runkiri.cloud once it's reserved. Kiri Cloud checks each name before it's
yours, usually within a day, and emails you; until then shares get a random address. If the name is free
and your plan has a slot left, it's asked for first; --no-reserve uses it only as the start of a random
address. --auth requires HTTP Basic Auth (`USER:PASS`, or a passcode alone with
any username) before forwarding to your service. --json prints
each event as a line of JSON (`event`: connecting, live, request, notice,
reconnecting or ended), for programs that run a share.

A plugin that adds a way to share gives it a flag: `kiri share web --FLAG`
shares container web that way, and its options are flags too (`--OPTION VALUE`,
or one of an option's choices alone). `kiri share --help` lists the flags your
plugins add. Plugins share containers, so a PORT must be one a running
container publishes. Ctrl+C stops the share.";

#[derive(Debug, Clone, Copy)]
pub(crate) struct Paint {
    on: bool,
}

impl Paint {
    pub(crate) fn new() -> Paint {
        Paint { on: io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
    }

    pub(crate) fn wrap(&self, code: &str, s: &str) -> String {
        if self.on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_owned() }
    }

    /// Kiri's mustard, #E0B420.
    pub(crate) fn accent(&self, s: &str) -> String {
        self.wrap("38;2;224;180;32", s)
    }
    pub(crate) fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
    pub(crate) fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    fn status(&self, code: u16) -> String {
        let text = if code == 0 { "---".to_owned() } else { code.to_string() };
        let color = match code {
            0 | 500.. => "31",
            400..=499 => "33",
            300..=399 => "36",
            _ => "32",
        };
        self.wrap(color, &text)
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else if v >= 100.0 { format!("{v:.0} {}", UNITS[i]) } else { format!("{v:.1} {}", UNITS[i]) }
}

fn limits_line(rate: u32, remaining: u64, warning: bool) -> String {
    let mut parts = vec![if rate == 0 { "no speed limit".to_owned() } else { format!("{}/s", human_bytes(rate as u64)) }];
    if remaining != u64::MAX {
        parts.push(format!("{} left this month", human_bytes(remaining)));
    }
    if warning {
        parts.push("browsers see a warning page first".into());
    }
    parts.join(" · ")
}

fn clock(t: SystemTime) -> String {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both variants write only into `tm`, which outlives the call.
    #[cfg(unix)]
    let failed = unsafe { libc::localtime_r(&secs, &mut tm) }.is_null();
    #[cfg(windows)]
    let failed = unsafe { libc::localtime_s(&mut tm, &secs) } != 0;
    if failed {
        return "--:--:--".into();
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

fn shorten(path: &str, max: usize) -> String {
    if path.chars().count() <= max {
        return path.to_owned();
    }
    let mut s: String = path.chars().take(max - 1).collect();
    s.push('…');
    s
}

/// Prints events the way `kiri share` shows them.
fn printer(target: String, protected: bool) -> impl Fn(Event) + Send + Sync + 'static {
    let p = Paint::new();
    let shown_url = Mutex::new(None::<String>);
    let header_done = AtomicBool::new(false);
    move |e| match e {
        Event::Connecting { server } => {
            if !header_done.swap(true, Ordering::Relaxed) {
                println!();
                println!("  {}  {}", p.accent(&p.bold("◆ Kiri Share")), p.dim(&format!("connecting to {server}…")));
            }
        }
        Event::Live { url, rate, remaining, warning, domains } => {
            let mut shown = shown_url.lock().unwrap_or_else(PoisonError::into_inner);
            if shown.as_deref() == Some(url.as_str()) {
                println!("  {}  {}", p.accent("●"), p.dim("back online"));
                return;
            }
            let first = shown.is_none();
            *shown = Some(url.clone());
            if !first {
                println!("  {}  {} {}", p.accent("●"), p.dim("new address:"), p.bold(&url));
                return;
            }
            println!("  {}  {:<9}{}", p.accent("●"), "linked", target);
            println!("  {}  {:<9}{}", p.accent("●"), "live", p.accent(&p.bold(&url)));
            for d in &domains {
                println!("  {}  {:<9}{}", p.accent("●"), "domain", p.accent(&p.bold(d)));
            }
            if protected {
                println!("  {}  {:<9}{}", p.accent("●"), "access", p.dim("Password protected"));
            }
            println!("     {:<9}{}", "", p.dim(&limits_line(rate, remaining, warning)));
            println!();
            println!("  {}", p.dim("Requests show up below. Press Ctrl+C to stop sharing."));
            println!();
        }
        Event::Request(r) => {
            println!(
                "  {}  {:<7} {}  {:<40} {:>7}  {:>9}",
                p.dim(&clock(r.at)),
                p.bold(&r.method),
                p.status(r.status),
                shorten(&r.path, 40),
                format!("{} ms", r.ms),
                human_bytes(r.bytes_out),
            );
        }
        Event::Notice(n) => println!("  {}  {n}", p.accent("!")),
        Event::Reconnecting { reason, delay } => {
            println!("  {}  {} {}", p.dim("↻"), p.dim(&reason), p.dim(&format!("— reconnecting in {:.1}s", delay.as_secs_f32())))
        }
        Event::Ended { reason, error } => {
            if error {
                eprintln!("  {}  {reason}", p.wrap("31", "✕"));
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ShareCliArgs {
    target: String,
    name: Option<String>,
    auth: Option<ShareAuth>,
    no_reserve: bool,
    json: bool,
}

fn parse_share_args(args: &[String]) -> io::Result<ShareCliArgs> {
    let mut target: Option<String> = None;
    let mut name: Option<String> = None;
    let mut flag_name = false;
    let mut auth: Option<ShareAuth> = None;
    let mut no_reserve = false;
    let mut json = false;
    let mut i = 0;

    while i < args.len() {
        let a = &args[i];
        if a == "--name" {
            let v = args.get(i + 1).ok_or_else(|| io::Error::other(USAGE))?;
            if v.is_empty() {
                return Err(io::Error::other("--name cannot be empty"));
            }
            if name.is_some() {
                return Err(io::Error::other(format!("unexpected argument `{v}`\n{USAGE}")));
            }
            name = Some(v.clone());
            flag_name = true;
            i += 2;
        } else if let Some(v) = a.strip_prefix("--name=") {
            if v.is_empty() {
                return Err(io::Error::other("--name cannot be empty"));
            }
            if name.is_some() {
                return Err(io::Error::other(format!("unexpected argument `{v}`\n{USAGE}")));
            }
            name = Some(v.to_owned());
            flag_name = true;
            i += 1;
        } else if a == "--auth" {
            let v = args.get(i + 1).ok_or_else(|| io::Error::other("--auth requires USER:PASS or PASSCODE"))?;
            auth = Some(ShareAuth::parse(v).map_err(|e| io::Error::other(format!("invalid --auth: {e}")))?);
            i += 2;
        } else if let Some(v) = a.strip_prefix("--auth=") {
            auth = Some(ShareAuth::parse(v).map_err(|e| io::Error::other(format!("invalid --auth: {e}")))?);
            i += 1;
        } else if a == "--no-reserve" {
            no_reserve = true;
            i += 1;
        } else if a == "--json" {
            json = true;
            i += 1;
        } else if a.starts_with('-') {
            return Err(io::Error::other(format!("unknown option `{a}`\n{USAGE}")));
        } else if target.is_none() {
            target = Some(a.clone());
            i += 1;
        } else if name.is_none() && !flag_name {
            name = Some(a.clone());
            i += 1;
        } else {
            return Err(io::Error::other(format!("unexpected argument `{a}`\n{USAGE}")));
        }
    }

    let target = target.ok_or_else(|| io::Error::other(USAGE))?;
    Ok(ShareCliArgs { target, name, auth, no_reserve, json })
}

pub fn run(args: &[String]) -> io::Result<()> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        println!("{USAGE}");
        return Ok(());
    }
    match args.first().map(String::as_str) {
        None => Err(io::Error::other(USAGE)),
        Some("login") => login_cli(&args[1..]),
        Some("logout") => {
            logout()?;
            println!("Signed out of Kiri Share.");
            Ok(())
        }
        Some("status") => status_cli(args.iter().any(|a| a == "--json")),
        Some("names") => names_cli(),
        Some("reserve") => {
            let p = Paint::new();
            let name = args.get(1).ok_or_else(|| io::Error::other("usage: kiri share reserve NAME"))?;
            let r = reserve(name)?;
            if r.pending {
                println!("  {}  Asked for {}", p.accent("◌"), p.bold(&r.url));
                println!("     {}", p.dim("We check each name before it's yours, usually within a day, and email you when it's decided."));
                println!("     {}", p.dim("Nobody else can ask for it meanwhile. See where it stands with `kiri share names`."));
            } else {
                println!("  {}  {} is yours: {}", p.accent("●"), p.bold(&r.name), p.accent(&p.bold(&r.url)));
                println!("     {}", p.dim(&format!("Share on it with `kiri PORT --name {}`.", r.name)));
            }
            Ok(())
        }
        Some("release") => {
            let name = args.get(1).ok_or_else(|| io::Error::other("usage: kiri share release NAME"))?;
            release(name)?;
            println!("Released `{name}`. Anyone can ask for it now.");
            Ok(())
        }
        Some(_) => {
            let json_flag = args.iter().any(|a| a == "--json");
            let parsed = match parse_share_args(args) {
                Ok(p) => p,
                Err(e) if json_flag => {
                    println!("{}", serde_json::json!({ "event": "ended", "reason": e.to_string(), "error": true }));
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let target = match resolve(&parsed.target) {
                Ok(t) => t,
                Err(e) if parsed.json => {
                    println!("{}", serde_json::json!({ "event": "ended", "reason": e.to_string(), "error": true }));
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let name = parsed.name;
            if let Some(n) = name.as_ref().filter(|_| !parsed.no_reserve) {
                let p = Paint::new();
                match auto_reserve(n) {
                    Ok(AutoReserve::Reserved(_) | AutoReserve::Requested(_) | AutoReserve::Waiting | AutoReserve::Full(_)) if parsed.json => {}
                    Ok(AutoReserve::Reserved(url)) => {
                        println!();
                        println!("  {}  Reserved {} for you. It's yours across restarts.", p.accent("●"), p.bold(&url));
                    }
                    Ok(AutoReserve::Requested(url)) => {
                        println!();
                        println!("  {}  Asked for {}; until it's approved (usually within a day)", p.accent("◌"), p.bold(&url));
                        println!("     {}", p.dim("this share gets a random address. We'll email you when it's decided."));
                    }
                    Ok(AutoReserve::Waiting) => {
                        println!();
                        println!("  {}  {}", p.accent("◌"), p.dim(&format!("{n} is waiting for review, so this share gets a random address for now.")));
                    }
                    Ok(AutoReserve::Full(limit)) => {
                        println!();
                        println!(
                            "  {}  {}",
                            p.dim("·"),
                            p.dim(&format!("Your plan's {limit} reserved name{} in use, so this address gets a random ending. See `kiri share names`.", if limit == 1 { " is" } else { "s are" }))
                        );
                    }
                    Ok(AutoReserve::Mine | AutoReserve::Unavailable) | Err(_) => {}
                }
            }
            let failed = Arc::new(Mutex::new(None::<String>));
            let protected = parsed.auth.is_some();
            let print: Box<dyn Fn(Event) + Send + Sync> = if parsed.json { Box::new(|e| println!("{}", event_json(&e))) } else { Box::new(printer(target.display.clone(), protected)) };
            let f = failed.clone();
            let traffic = TrafficFile::start();
            let handle = start(Options { target, name, app: false, auth: parsed.auth }, move |e| {
                if let Event::Ended { reason, error: true } = &e {
                    *f.lock().unwrap_or_else(PoisonError::into_inner) = Some(reason.clone());
                }
                if let Some(t) = &traffic {
                    t.on(&e);
                }
                print(e);
            });
            let handle = match handle {
                Ok(h) => h,
                Err(e) if parsed.json => {
                    println!("{}", serde_json::json!({ "event": "ended", "reason": e.to_string(), "error": true }));
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            handle.wait();
            match failed.lock().unwrap_or_else(PoisonError::into_inner).take() {
                Some(_) => Err(io::Error::other("the tunnel closed")),
                None => Ok(()),
            }
        }
    }
}

fn login_cli(args: &[String]) -> io::Result<()> {
    let p = Paint::new();
    if let Some(i) = args.iter().position(|a| a == "--dev") {
        let login = args.get(i + 1).map_or("dev", String::as_str);
        let who = login_dev(login)?;
        println!("Signed in to Kiri Share as {} (development edge).", p.bold(&who));
        return Ok(());
    }
    let code = login_start()?;
    println!();
    println!("  {}  Sign in to Kiri Share with GitHub", p.accent(&p.bold("◆")));
    println!("     Open {} and enter", p.bold(&code.verification_uri));
    println!();
    println!("         {}", p.accent(&p.bold(&code.user_code)));
    println!();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(&code.verification_uri).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    #[cfg(windows)]
    let _ = std::process::Command::new("cmd").args(["/c", "start", "", &code.verification_uri]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    println!("     {}", p.dim("Waiting for you to approve…"));
    let mut wait = code.interval;
    loop {
        std::thread::sleep(wait);
        match login_poll(&code)? {
            LoginPoll::Pending(next) => wait = next,
            LoginPoll::Done(who) => {
                println!("  {}  Signed in as {}.", p.accent("●"), p.bold(&who));
                return Ok(());
            }
        }
    }
}

fn names_cli() -> io::Result<()> {
    let p = Paint::new();
    let n = names()?;
    let limit = n.limit.map_or_else(|| "no limit".to_owned(), |l| format!("{} of {l} used", n.items.len()));
    println!("  {}  {}", p.accent(&p.bold("◆ Reserved names")), p.dim(&limit));
    if n.items.is_empty() {
        println!("     {}", p.dim("None yet. Ask for one with `kiri share reserve NAME`."));
    }
    for r in &n.items {
        if r.pending {
            println!("     {:<24} {}  {}", p.bold(&r.name), p.accent("◌ waiting"), p.dim("for review, usually within a day"));
        } else {
            let state = if r.in_use { p.accent("● live") } else { p.dim("○ idle") };
            println!("     {:<24} {}  {}", p.bold(&r.name), state, p.dim(&r.url));
        }
    }
    if !n.refused.is_empty() {
        println!();
        println!("  {}", p.bold("Not approved"));
        for r in &n.refused {
            println!("     {:<24} {}  {}", p.bold(&r.name), p.dim("✕"), p.dim(&r.reason));
        }
    }
    Ok(())
}

/// An event as `kiri share --json` prints it: `event` names it, the other fields are its own.
fn event_json(e: &Event) -> serde_json::Value {
    use serde_json::json;
    match e {
        Event::Connecting { server } => json!({ "event": "connecting", "server": server }),
        Event::Live { url, rate, remaining, warning, domains } => {
            json!({ "event": "live", "url": url, "rate": rate, "remaining": remaining, "warning": warning, "domains": domains })
        }
        Event::Request(r) => json!({
            "event": "request", "method": r.method, "path": r.path, "status": r.status, "ms": r.ms,
            "bytes_in": r.bytes_in, "bytes_out": r.bytes_out,
            "at": r.at.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        }),
        Event::Notice(text) => json!({ "event": "notice", "text": text }),
        Event::Reconnecting { reason, delay } => json!({ "event": "reconnecting", "reason": reason, "delay_ms": delay.as_millis() as u64 }),
        Event::Ended { reason, error } => json!({ "event": "ended", "reason": reason, "error": error }),
    }
}

fn status_cli(json: bool) -> io::Result<()> {
    let p = Paint::new();
    let cfg = load()?;
    let srv = server(&cfg);
    if json {
        // Signed in or not, for programs: `{"signed_in", "server", "login"}`.
        let login = match cfg.token {
            Some(_) => whoami().ok().and_then(|v| v["login"].as_str().map(str::to_owned)),
            None => None,
        };
        println!("{}", serde_json::json!({ "signed_in": login.is_some(), "server": srv.host, "login": login }));
        return Ok(());
    }
    if cfg.token.is_none() {
        println!("Not signed in to Kiri Share ({}). Run `kiri share login`.", srv.host);
        return Ok(());
    }
    let v = whoami()?;
    let rate = v["limits"]["rate"].as_u64().unwrap_or(0) as u32;
    let cap = v["usage"]["cap"].as_u64().unwrap_or(u64::MAX);
    let used = v["usage"]["used"].as_u64().unwrap_or(0);
    println!("  {}  {}", p.accent(&p.bold("◆ Kiri Share")), p.dim(&srv.host));
    println!("     {:<10}{}", "account", p.bold(v["login"].as_str().unwrap_or("?")));
    println!("     {:<10}{}", "trust", v["trust"].as_i64().unwrap_or(0));
    match v["limits"]["tunnels"].as_u64() {
        Some(n) => println!("     {:<10}up to {n} at once", "tunnels"),
        None => println!("     {:<10}no limit", "tunnels"),
    }
    println!("     {:<10}{}", "speed", if rate == 0 { "no limit".to_owned() } else { format!("{}/s", human_bytes(rate as u64)) });
    if cap == u64::MAX {
        println!("     {:<10}{} this month, no cap", "used", human_bytes(used));
    } else {
        println!("     {:<10}{} of {} this month", "used", human_bytes(used), human_bytes(cap));
    }
    if v["limits"]["warning"].as_bool() == Some(true) {
        println!("     {:<10}browsers see a warning page first", "visitors");
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn each_kiri_keeps_its_own_sign_in() {
        use super::resolve_config_path as at;
        let home = std::env::temp_dir().join(format!("kiri-home-{}", std::process::id()));
        // Outside a test, under HOME: Kiri's stays where it always was, a feature app's beside its state.
        assert_eq!(at(None, Some(home.clone()), ".kiri", false).unwrap(), home.join(".kiri/share.json"));
        assert_eq!(at(None, Some(home.clone()), ".kiri-builds", false).unwrap(), home.join(".kiri-builds/share.json"));
        assert_eq!(at(None, Some(home.clone()), ".kiri-repro", false).unwrap(), home.join(".kiri-repro/share.json"));
        assert_eq!(super::state_file(&home, ".kiri"), home.join(".kiri/share.json"));
        assert!(at(None, None, ".kiri", false).is_err(), "no HOME, no guess");
        // KIRI_SHARE_CONFIG wins, test or not; an empty one is no setting.
        assert_eq!(at(Some("/x/share.json".into()), Some(home.clone()), ".kiri", true).unwrap(), std::path::PathBuf::from("/x/share.json"));
        assert_eq!(at(Some("".into()), Some(home.clone()), ".kiri", false).unwrap(), home.join(".kiri/share.json"));
        // A test build never reaches the person's file, whatever HOME says.
        let p = at(None, Some(home.clone()), ".kiri", true).unwrap();
        assert!(p.starts_with(std::env::temp_dir()) && !p.starts_with(&home), "{}", p.display());
        // And this test binary is one: its own sign-in file, not HOME's.
        if std::env::var_os("KIRI_SHARE_CONFIG").is_none() {
            assert_eq!(super::config_path().unwrap(), super::test_config_path());
        }
    }

    #[test]
    fn each_test_has_its_own_sign_in_file() {
        let mine = super::test_config_path();
        assert_eq!(mine, super::test_config_path(), "stable within a test");
        assert!(mine.starts_with(std::env::temp_dir()) && mine.to_string_lossy().contains("each_test_has_its_own_sign_in_file"), "{}", mine.display());
        // Another test (another libtest thread name) has another file.
        let other = std::thread::Builder::new().name("share::tests::another_test".into()).spawn(super::test_config_path).unwrap().join().unwrap();
        assert_ne!(mine, other);
        // Work this test starts keeps its file, as the window's workers do.
        assert_eq!(super::spawn(super::test_config_path).join().unwrap(), mine, "a worker keeps the test's file");
        assert_eq!(super::spawn(|| super::spawn(super::test_config_path).join().unwrap()).join().unwrap(), mine, "and its workers too");
        if std::env::var_os("KIRI_SHARE_CONFIG").is_none() {
            assert_eq!(super::spawn(|| super::config_path().unwrap()).join().unwrap(), mine);
        }
    }

    #[test]
    fn discover_asks_the_sign_in_server_without_a_token() {
        let cfg = super::Config { server: Some("cloud.example.com:8443".into()), token: Some("ks_secret".into()), login: Some("ada".into()), device: "d".into() };
        let (srv, path, token) = super::discover_request(&cfg, " ada+x@acme.dev ");
        assert_eq!(token, None, "never a token, even signed in");
        assert_eq!(path, "/v1/sso/discover?email=ada%2Bx%40acme.dev");
        if std::env::var_os("KIRI_SHARE_SERVER").is_none() {
            assert_eq!((srv.host.as_str(), srv.port), ("cloud.example.com", 8443), "the person's own server");
            let (srv, ..) = super::discover_request(&super::Config::default(), "a@b.co");
            assert_eq!(srv.host, "edge.runkiri.com", "Kiri Cloud's by default");
        }
    }

    #[test]
    fn discovery_reads_only_plain_fields() {
        use super::parse_discovery;
        use serde_json::json;
        let d = parse_discovery(&json!({"sso": true, "team": {"name": "Acme", "slug": "acme"}, "start_url": "https://x/v1/orgs/1/sso/start", "provider": "Okta"}));
        assert_eq!((d.sso, d.team.as_ref().map(|t| t.slug.as_str()), d.provider.as_deref()), (true, Some("acme"), Some("Okta")));
        assert_eq!(parse_discovery(&json!({"sso": true, "team": {"name": "Acme", "slug": "acme"}})).provider, None);
        // No team, or a slug that isn't one: nothing found.
        assert_eq!(parse_discovery(&json!({"sso": true, "provider": "Okta"})), super::Discovery::default());
        assert_eq!(parse_discovery(&json!({"sso": true, "team": {"slug": "<b>x</b>"}})), super::Discovery::default());
        // Control characters go; a missing name falls back to the slug.
        let d = parse_discovery(&json!({"sso": true, "team": {"slug": "Acme", "name": "Ac\u{7}me"}, "provider": "\u{0}"}));
        assert_eq!((d.team.as_ref().map(|t| (t.slug.as_str(), t.name.as_str())), d.provider), (Some(("acme", "Acme")), None));
        assert_eq!(parse_discovery(&json!({"sso": false, "team": {"slug": "acme"}})).team.map(|t| t.name), Some("acme".into()));
        for good in ["ada@acme.dev", " ada@acme.co.uk "] {
            assert!(super::plausible_email(good), "{good}");
        }
        for bad in ["ada", "@acme.dev", "ada@acme", "ada@.acme.dev", "ada@acme.dev.", "a da@acme.dev", "ada@@acme.dev"] {
            assert!(!super::plausible_email(bad), "{bad}");
        }
        assert_eq!(super::encode_query_component("ada+x@acme.dev"), "ada%2Bx%40acme.dev");
        let e = super::sso_discover("not an email").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_name_waiting_for_review_is_pending() {
        let v = serde_json::json!({ "name": "acme-shop", "url": "https://acme-shop.runkiri.cloud", "in_use": false, "status": "pending", "created_at": "2026-11-01T05:00:00Z" });
        assert!(super::reserved_name(&v).pending);
        let v = serde_json::json!({ "name": "acme-shop", "url": "https://acme-shop.runkiri.cloud", "in_use": true, "status": "approved" });
        assert!(!super::reserved_name(&v).pending);
        // Edges from before review send no status: the name is theirs.
        let v = serde_json::json!({ "name": "acme-shop", "url": "https://acme-shop.runkiri.cloud", "in_use": true });
        assert!(!super::reserved_name(&v).pending);
    }

    #[test]
    fn a_kiri_share_writes_its_traffic_for_the_window() {
        let dir = std::env::temp_dir().join(format!("kiri-traffic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = TrafficFile::new(dir.join("1.json"));
        f.on(&Event::Live { url: "https://dock-4k.runkiri.cloud".into(), rate: 0, remaining: 0, warning: false, domains: Vec::new() });
        let req = |i, o| Event::Request(Request { method: "GET".into(), path: "/".into(), status: 200, ms: 1, bytes_in: i, bytes_out: o, at: SystemTime::now() });
        f.on(&req(100, 2000));
        f.on(&req(50, 48));
        f.write();
        assert_eq!(traffic_in(&dir).get("https://dock-4k.runkiri.cloud"), Some(&[2, 150, 2048]));
        f.on(&Event::Ended { reason: "stopped".into(), error: false });
        assert!(traffic_in(&dir).is_empty(), "removed when it ends");
        // A late timer tick or event after `Ended` must never resurrect the traffic file.
        f.write();
        f.on(&Event::Live { url: "https://dock-4k.runkiri.cloud".into(), rate: 0, remaining: 0, warning: false, domains: Vec::new() });
        assert!(traffic_in(&dir).is_empty(), "must not resurrect after Ended");
        assert!(!f.path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn events_print_as_json_lines() {
        let live = event_json(&Event::Live { url: "https://a.runkiri.cloud".into(), rate: 0, remaining: 5, warning: false, domains: vec![] });
        assert_eq!(live["event"], "live");
        assert_eq!(live["url"], "https://a.runkiri.cloud");
        let end = event_json(&Event::Ended { reason: "stopped".into(), error: false });
        assert_eq!((end["event"].as_str(), end["error"].as_bool()), (Some("ended"), Some(false)));
        let wait = event_json(&Event::Reconnecting { reason: "edge closed".into(), delay: Duration::from_millis(1500) });
        assert_eq!(wait["delay_ms"], 1500);
        assert!(!event_json(&Event::Notice("hi".into())).to_string().contains('\n'));
    }

    use super::*;

    #[test]
    fn a_name_held_a_moment_ago_is_waited_for() {
        let busy = "that name is already in use by another of your tunnels";
        assert!(still_closing(busy, Some(Instant::now())), "our own last connection, still closing on the edge");
        assert!(!still_closing(busy, None), "never live: someone else has it");
        assert!(!still_closing(busy, Instant::now().checked_sub(RECLAIM + Duration::from_secs(1))), "long gone: give up");
        assert!(!still_closing("you've used this month's free transfer", Some(Instant::now())));
    }

    #[test]
    fn request_lines() {
        assert_eq!(parse_request_line(b"GET /a?b=1 HTTP/1.1\r\nHost: x\r\n\r\n"), Some(("GET".into(), "/a?b=1".into())));
        assert_eq!(parse_request_line(b"POST / HTTP/1.0\r\n"), Some(("POST".into(), "/".into())));
        assert_eq!(parse_request_line(b"get / HTTP/1.1\r\n"), None);
        assert_eq!(parse_request_line(b"GET /\r\n"), None);
        assert_eq!(parse_request_line(b"\x16\x03\x01binary"), None);
        assert_eq!(parse_request_line(b"GET / HTTP/1.1"), None, "no line end yet");
    }

    #[test]
    fn status_lines() {
        assert_eq!(parse_status_line(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(parse_status_line(b"HTTP/1.0 404 Not Found\r\n"), Some(404));
        assert_eq!(parse_status_line(b"HTTP/1.1 101\r\n"), Some(101));
        assert_eq!(parse_status_line(b"HTTP/1.1 2000 OK"), None);
        assert_eq!(parse_status_line(b"<html>"), None);
    }

    #[test]
    fn server_addresses() {
        assert_eq!(parse_server("edge.runkiri.com"), ("edge.runkiri.com".into(), 443));
        assert_eq!(parse_server("https://Edge.Example:8443/"), ("edge.example".into(), 8443));
        assert_eq!(parse_server("localhost:"), ("localhost:".into(), 443));
    }

    /// A malformed anchor in the trusted list is skipped, not fatal: the
    /// store still holds every certificate that parses.
    #[test]
    fn merged_roots_skip_a_cert_that_fails_to_add() {
        // The bundled set, not this machine's store: every one of them
        // parses, where a store may hold one rustls skips already.
        let certs = crate::roots::bundled().to_vec();
        let mut with_bad = certs.clone();
        let good: &[u8] = certs[0].as_ref();
        let bad = rustls::pki_types::CertificateDer::from(good[..good.len() / 2].to_vec());
        with_bad.push(bad);
        let no_ca = None;
        let roots = root_store(&with_bad, no_ca).unwrap();
        assert_eq!(
            roots.len(),
            certs.len(),
            "the truncated cert is skipped, the rest land"
        );
        assert_eq!(roots.len(), with_bad.len() - 1);
    }

    /// KIRI_SHARE_CA stays loud: a PEM section that doesn't decode fails
    /// `root_store` (what `tls_config` builds from the variable), a
    /// parseable CA is added and passes. (A file with no PEM sections at
    /// all iterates as empty upstream, pki-types 1.15.) `root_store` is
    /// called with the file, not through the variable: setting one races
    /// every other test reading the environment.
    #[test]
    fn kiri_share_ca_fails_loud_but_a_valid_ca_is_added() {
        let dir = std::env::temp_dir();
        let bad = dir.join(format!("kiri-share-ca-bad-{}.pem", std::process::id()));
        std::fs::write(
            &bad,
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&key).unwrap();
        let good = dir.join(format!("kiri-share-ca-good-{}.pem", std::process::id()));
        std::fs::write(&good, ca.pem()).unwrap();
        let oversized = dir.join(format!("kiri-share-ca-big-{}.pem", std::process::id()));
        std::fs::write(&oversized, vec![b'A'; MAX_SHARE_CA_BYTES as usize + 1]).unwrap();
        let loud = root_store(&[], Some(&bad)).is_err();
        let added = root_store(&[], Some(&good)).is_ok_and(|r| r.len() == 1);
        let too_big = root_store(&[], Some(&oversized)).is_err();
        let _ = std::fs::remove_file(&bad);
        let _ = std::fs::remove_file(&good);
        let _ = std::fs::remove_file(&oversized);
        assert!(loud, "an undecodable KIRI_SHARE_CA fails loudly");
        assert!(added, "a parseable KIRI_SHARE_CA is added");
        assert!(too_big, "an oversized KIRI_SHARE_CA is refused");
    }

    #[test]
    fn targets() {
        assert_eq!(port_or_addr("3000").unwrap().addr, "localhost:3000");
        assert!(port_or_addr("0").is_none());
        assert!(port_or_addr("99999").is_none());
        let t = port_or_addr("api.internal:8080").unwrap();
        assert_eq!((t.addr.as_str(), t.label.as_str()), ("api.internal:8080", "api"));
        assert_eq!(port_or_addr("127.0.0.1:5173").unwrap().label, "");
        assert_eq!(port_or_addr("[::1]:3000").unwrap().addr, "[::1]:3000");
        assert!(port_or_addr("web").is_none());
    }

    #[test]
    fn container_ports() {
        let inspect = json!({"NetworkSettings": {"Ports": {
            "443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
            "80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
            "53/udp": [{"HostIp": "", "HostPort": "5353"}],
            "9000/tcp": null,
        }}});
        assert_eq!(published_port(&inspect, None).as_deref(), Some("localhost:8080"));
        // The Share picker's port: the one asked for, or none.
        assert_eq!(published_port(&inspect, Some(8443)).as_deref(), Some("127.0.0.1:8443"));
        assert_eq!(published_port(&inspect, Some(5353)), None, "udp isn't shared");
        assert_eq!(published_port(&inspect, Some(9999)), None);
        assert_eq!(published_port(&json!({"NetworkSettings": {"Ports": {"80/tcp": null}}}), None), None);
    }

    #[test]
    fn http_answers() {
        let (s, v) = parse_http_response(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n{\"ok\":true}").unwrap();
        assert_eq!((s, v["ok"].as_bool()), (200, Some(true)));
        let (s, v) = parse_http_response(b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n").unwrap();
        assert_eq!((s, v["a"].as_i64()), (202, Some(1)));
        assert!(parse_http_response(b"garbage").is_err());
    }

    #[test]
    fn sizes_and_limits() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(512 * 1024), "512 KB");
        assert_eq!(limits_line(512 * 1024, 10 << 30, true), "512 KB/s · 10.0 GB left this month · browsers see a warning page first");
        assert_eq!(limits_line(0, u64::MAX, false), "no speed limit");
    }

    #[test]
    fn machine_ids_hash_the_hardware_id() {
        let ioreg = "+-o J316sAP  <class IOPlatformExpertDevice>\n    {\n      \"IOPlatformSerialNumber\" = \"C02XYZ\"\n      \"IOPlatformUUID\" = \"5D1E8C2A-0B7F-4E21-9A3C-6F0D2B9E1A44\"\n    }\n";
        let uuid = platform_uuid(ioreg).unwrap();
        assert_eq!(uuid, "5D1E8C2A-0B7F-4E21-9A3C-6F0D2B9E1A44");
        assert_eq!(platform_uuid("no such line"), None);
        let id = machine_hash(uuid);
        assert_eq!(id.len(), 24);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!id.contains("5d1e8c2a") && !id.to_uppercase().contains("5D1E8C2A"), "never the id itself");
        assert_eq!(id, machine_hash(uuid), "stable");
        assert_ne!(id, machine_hash("another"));
        // This computer's: the same every call, and never empty.
        assert_eq!(machine_id("dev1"), machine_id("dev1"));
        assert!(!machine_id("dev1").is_empty());
    }

    #[test]
    fn host_names_are_one_short_line() {
        assert_eq!(clean_host("  paul-mbp\n"), "paul-mbp");
        assert_eq!(clean_host("a\u{7}b"), "ab");
        assert_eq!(clean_host(&"x".repeat(100)).chars().count(), 64);
        assert_eq!(clean_host("Paul’s MacBook Pro"), "Paul’s MacBook Pro");
    }

    #[test]
    fn live_tunnels_read_from_the_edge() {
        let t = live_tunnel(&json!({
            "name": "api-7fq2ab", "label": "api", "url": "https://api-7fq2ab.runkiri.cloud", "machine": "m1", "device": "d1", "host": "paul-desktop",
            "kind": "app", "client": "Kiri Dev 0.9.4", "target": "api (localhost:3000)", "started": 1_800_000_000u64,
        }));
        assert_eq!((t.name.as_str(), t.label.as_str(), t.host.as_str(), t.kind.as_str(), t.started), ("api-7fq2ab", "api", "paul-desktop", "app", 1_800_000_000));
        // An edge that leaves fields out: the name is the label.
        assert_eq!(live_tunnel(&json!({ "name": "x" })), LiveTunnel { name: "x".into(), label: "x".into(), ..Default::default() });
    }

    #[test]
    fn config_round_trip() {
        let dir = std::env::temp_dir().join(format!("kiri-share-test-{}", std::process::id()));
        let path = dir.join("share.json");
        // SAFETY: this is the only test that reads KIRI_SHARE_CONFIG.
        unsafe { std::env::set_var("KIRI_SHARE_CONFIG", &path) };
        let cfg = load().unwrap();
        assert_eq!(cfg.device.len(), 32, "a device id is made on first load");
        let saved = Config { server: Some("edge.example:8443".into()), token: Some("ks_x".into()), login: Some("ada".into()), device: cfg.device.clone() };
        save(&saved).unwrap();
        assert_eq!(load().unwrap(), saved);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn build_key_is_the_one_built_with() {
        let built = option_env!("KIRI_SHARE_BUILD_KEY").filter(|v| !v.trim().is_empty());
        match (built.and_then(proto::attest::parse_key), build_key()) {
            (None, None) => {}
            (Some(want), Some(got)) => {
                assert_eq!(want, got);
                let (_, masked, _) = BUILD_KEY.unwrap();
                assert_ne!(masked, got.1, "stored masked");
            }
            (want, got) => panic!("built with {:?}, have {:?}", want.map(|k| k.0), got.map(|k| k.0)),
        }
    }

    #[test]
    fn backoff_grows_with_jitter_and_caps() {
        assert!(backoff(0) >= Duration::from_millis(250) && backoff(0) <= Duration::from_millis(750));
        assert!(backoff(20) <= Duration::from_secs(45));
    }

    #[test]
    fn device_code_lifetimes_are_clamped() {
        let now = Instant::now();
        assert_eq!(device_code_deadline(now, 900), now + Duration::from_secs(900));
        // A hostile expires_in neither panics nor waits more than an hour.
        assert_eq!(device_code_deadline(now, u64::MAX), now + Duration::from_secs(MAX_DEVICE_CODE_SECS));
    }

    #[test]
    fn remote_share_targets_are_flagged() {
        for remote in ["10.0.0.5:6379", "169.254.169.254:80", "nas.home.arpa:445", "[fd00::1]:8080"] {
            let t = port_or_addr(remote).unwrap();
            assert!(target_is_global(&t), "{remote} should be flagged as non-localhost");
            let msg = non_local_warning(&t).unwrap();
            assert!(msg.contains("not localhost") && msg.contains(&t.display), "{msg}");
        }
        for local in [
            "3000",
            "localhost:3000",
            "LOCALHOST:3000",
            "127.0.0.1:5173",
            "127.0.0.2:8080",
            "[::1]:3000",
            "0.0.0.0:3000",
            "[::]:3000",
            "[::ffff:127.0.0.1]:3000",
        ] {
            let t = port_or_addr(local).unwrap();
            assert!(!target_is_global(&t), "{local} should be treated as local");
            assert!(non_local_warning(&t).is_none());
        }
    }

    #[test]
    fn traffic_and_state_files_are_user_only_0600() {
        let dir = std::env::temp_dir().join(format!("kiri-traffic-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let f = TrafficFile::new(dir.join("t.json"));
        *f.url.lock().unwrap() = "https://demo.runkiri.cloud".into();
        f.counts[0].store(1, Ordering::Relaxed);
        f.counts[1].store(2, Ordering::Relaxed);
        f.counts[2].store(3, Ordering::Relaxed);
        f.write();
        assert!(f.path.is_file());
        let leftover_tmp = || {
            std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .any(|e| e.path().extension().is_some_and(|x| x == "tmp"))
        };
        assert!(!leftover_tmp(), "no .tmp files left behind after atomic write");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&f.path), 0o600);

            // Atomic write uses create_new on a unique temp file and atomically
            // replaces the target without following a pre-existing symlink.
            let victim = dir.join("victim");
            std::fs::write(&victim, b"untouched").unwrap();
            let state_path = dir.join("share.json");
            std::os::unix::fs::symlink(&victim, &state_path).unwrap();
            write_private_atomic(&state_path, b"{\"device\":\"abc\"}", true).unwrap();
            assert!(!std::fs::symlink_metadata(&state_path).unwrap().file_type().is_symlink());
            assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
            assert_eq!(std::fs::read(&state_path).unwrap(), b"{\"device\":\"abc\"}");
            assert_eq!(mode(&state_path), 0o600);
            assert!(!leftover_tmp());

            // Pre-existing symlink at a candidate temp filename is skipped
            // (never followed) thanks to `create_new(true)`.
            let colliding_tmp = dir.join("colliding.tmp");
            let fallback_tmp = dir.join("fallback.tmp");
            std::os::unix::fs::symlink(&victim, &colliding_tmp).unwrap();
            let mut candidates = [colliding_tmp.clone(), fallback_tmp.clone()].into_iter();
            write_private_atomic_with(&state_path, b"{\"device\":\"def\"}", true, || candidates.next().unwrap()).unwrap();
            assert!(candidates.next().is_none(), "colliding symlink must be skipped to fallback candidate");
            assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
            assert_eq!(std::fs::read(&state_path).unwrap(), b"{\"device\":\"def\"}");
            assert_eq!(mode(&state_path), 0o600);
            let _ = std::fs::remove_file(&colliding_tmp);
            assert!(!leftover_tmp());
        }

        // Rename error (target is a directory) cleans up its temporary file.
        let dir_target = dir.join("not-a-file");
        std::fs::create_dir_all(&dir_target).unwrap();
        assert!(write_private_atomic(&dir_target, b"data", false).is_err());
        assert!(!leftover_tmp(), "temp file must be removed when rename fails");

        // Concurrent TrafficFile writes and `Event::Ended` never leave a
        // resurrected traffic file or stray temp files behind.
        for i in 0..32 {
            let tf = Arc::new(TrafficFile::new(dir.join(format!("race-{i}.json"))));
            *tf.url.lock().unwrap() = "https://race.runkiri.cloud".into();
            let writer = tf.clone();
            let t = std::thread::spawn(move || {
                for _ in 0..20 {
                    writer.write();
                }
            });
            tf.on(&Event::Ended { reason: "stopped".into(), error: false });
            t.join().unwrap();
            assert!(!tf.path.exists(), "race-{i}.json resurrected after Ended");
        }
        assert!(!leftover_tmp());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn encode_b64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 { TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[(b2 & 0x3f) as usize] as char } else { '=' });
        }
        out
    }

    fn basic_header(user: &str, pass: &str) -> String {
        format!("Basic {}", encode_b64(format!("{user}:{pass}").as_bytes()))
    }

    struct FakeEdge {
        srv: rustls::ServerConnection,
        sock: TcpStream,
        plain: Vec<u8>,
        stop: Arc<Stopper>,
        ev_rx: mpsc::Receiver<Event>,
        loop_thread: Option<JoinHandle<End>>,
    }

    impl FakeEdge {
        fn start(target_addr: String, auth: Option<ShareAuth>) -> Self {
            let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
            let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap();
            srv_cfg.alpn_protocols = vec![proto::ALPN.to_vec()];
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert_der).unwrap();
            let mut cli_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cli_cfg.alpn_protocols = vec![proto::ALPN.to_vec()];

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let accept_thread = std::thread::spawn(move || listener.accept().unwrap().0);
            let mut client_sock = TcpStream::connect(addr).unwrap();
            let mut server_sock = accept_thread.join().unwrap();
            let _ = client_sock.set_nodelay(true);
            let _ = server_sock.set_nodelay(true);
            let _ = client_sock.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = server_sock.set_read_timeout(Some(Duration::from_secs(5)));

            let mut server_tls = rustls::ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            let mut client_tls = rustls::ClientConnection::new(Arc::new(cli_cfg), ServerName::try_from("localhost").unwrap()).unwrap();
            let srv_hs = std::thread::spawn(move || {
                while server_tls.is_handshaking() {
                    server_tls.complete_io(&mut server_sock).unwrap();
                }
                (server_tls, server_sock)
            });
            while client_tls.is_handshaking() {
                client_tls.complete_io(&mut client_sock).unwrap();
            }
            let (server_tls, server_sock) = srv_hs.join().unwrap();
            client_tls.set_buffer_limit(None);

            let (ev_tx, ev_rx) = mpsc::channel();
            let stop = Arc::new(Stopper::with_auth(auth));
            *stop.sock.lock().unwrap() = Some(client_sock.try_clone().unwrap());
            let mut reader = client_sock.try_clone().unwrap();
            let sess = Arc::new(Session {
                tls: Mutex::new(client_tls),
                sock: client_sock,
                streams: Mutex::new(HashMap::new()),
                target: Target { addr: target_addr, label: "app".into(), display: "app".into() },
                on_event: Arc::new(move |ev| {
                    let _ = ev_tx.send(ev);
                }),
                offline_notice: Mutex::new(None),
                token: "tok".into(),
                device: "dev".into(),
                srv: Server { host: "localhost".into(), dial: addr.to_string(), port: addr.port() },
                lanes: Lanes::default(),
                stop: stop.clone(),
            });
            *stop.active.lock().unwrap() = Some(Arc::downgrade(&sess));
            let loop_sess = sess.clone();
            let loop_thread = std::thread::spawn(move || {
                let mut welcomed = None;
                read_loop(&loop_sess, &mut reader, &mut welcomed)
            });

            Self { srv: server_tls, sock: server_sock, plain: Vec::new(), stop, ev_rx, loop_thread: Some(loop_thread) }
        }

        fn send_msg(&mut self, msg: Msg<'_>) {
            let mut buf = Vec::new();
            msg.encode(&mut buf);
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                let n = self.srv.writer().write(slice).unwrap();
                slice = &slice[n..];
                while self.srv.wants_write() {
                    self.srv.write_tls(&mut self.sock).unwrap();
                }
            }
        }

        fn open_stream(&mut self, stream: u32) {
            self.send_msg(Msg::Open { stream, remote: "127.0.0.1" });
        }

        fn next_frame(&mut self) -> Option<Vec<u8>> {
            let mut raw = [0u8; 16 * 1024];
            loop {
                if self.plain.len() >= 4
                    && let Ok(len) = proto::frame_len(self.plain[..4].try_into().unwrap())
                    && self.plain.len() >= len
                {
                    let frame = self.plain[..len].to_vec();
                    self.plain.drain(..len);
                    return Some(frame);
                }
                let n = match self.sock.read(&mut raw) {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => n,
                };
                let mut input = &raw[..n];
                while !input.is_empty() {
                    self.srv.read_tls(&mut input).unwrap();
                    self.srv.process_new_packets().unwrap();
                    match self.srv.reader().read_to_end(&mut self.plain) {
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => panic!("edge tls read failed: {e}"),
                    }
                }
                while self.srv.wants_write() {
                    let _ = self.srv.write_tls(&mut self.sock);
                }
            }
        }

        fn read_stream_to_end(&mut self, target_stream: u32) -> (Vec<u8>, bool) {
            let mut out = Vec::new();
            let mut was_reset = false;
            while let Some(frame) = self.next_frame() {
                match proto::decode(&frame).unwrap() {
                    Msg::Data { stream, data } if stream == target_stream => out.extend_from_slice(data),
                    Msg::Close { stream } if stream == target_stream => break,
                    Msg::Reset { stream } if stream == target_stream => {
                        was_reset = true;
                        break;
                    }
                    Msg::Window { .. } => {}
                    _ => {}
                }
            }
            (out, was_reset)
        }

        fn read_until(&mut self, target_stream: u32, needle: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            while let Some(frame) = self.next_frame() {
                match proto::decode(&frame).unwrap() {
                    Msg::Data { stream, data } if stream == target_stream => {
                        out.extend_from_slice(data);
                        if out.windows(needle.len()).any(|w| w == needle) {
                            break;
                        }
                    }
                    Msg::Close { stream } | Msg::Reset { stream } if stream == target_stream => break,
                    _ => {}
                }
            }
            out
        }

        fn next_request_event(&self) -> Request {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(ev) = self.ev_rx.recv_timeout(Duration::from_millis(50))
                    && let Event::Request(r) = ev
                {
                    return r;
                }
            }
            panic!("timed out waiting for Event::Request");
        }
    }

    impl Drop for FakeEdge {
        fn drop(&mut self) {
            *self.stop.stopped.lock().unwrap() = true;
            self.stop.cv.notify_all();
            let _ = self.sock.shutdown(Shutdown::Both);
            if let Some(s) = self.stop.sock.lock().unwrap().as_ref() {
                let _ = s.shutdown(Shutdown::Both);
            }
            if let Some(t) = self.loop_thread.take() {
                let _ = t.join();
            }
        }
    }

    #[test]
    fn share_auth_parsing_and_debug_redaction() {
        assert!(ShareAuth::parse("").is_err());
        assert!(ShareAuth::parse("alice:").is_err());
        assert!(ShareAuth::parse("bad\rpass").is_err());
        assert!(ShareAuth::parse("bad\npass").is_err());
        assert!(ShareAuth::parse("bad\0pass").is_err());

        let up = ShareAuth::parse("alice:s3cr3t:colon").unwrap();
        assert!(up.matches_header(&basic_header("alice", "s3cr3t:colon")));
        assert!(!up.matches_header(&basic_header("bob", "s3cr3t:colon")));
        assert!(!up.matches_header(&basic_header("alice", "wrong")));

        let passcode = ShareAuth::parse("pass-99").unwrap();
        assert!(passcode.matches_header(&basic_header("", "pass-99")));
        assert!(passcode.matches_header(&basic_header("anyone", "pass-99")));
        assert!(!passcode.matches_header(&basic_header("anyone", "pass-98")));

        let opts = Options { target: Target::default(), name: Some("app".into()), app: true, auth: Some(up.clone()) };
        let dbg = format!("{up:?} {opts:?}");
        assert!(!dbg.contains("s3cr3t"), "Debug must redact credentials: {dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");

        let stop = Arc::new(Stopper::with_auth(Some(passcode)));
        let dbg_stop = format!("{stop:?}");
        assert!(!dbg_stop.contains("pass-99"), "Stopper Debug must redact passcode: {dbg_stop}");
    }

    #[test]
    fn ct_eq_and_basic_auth_header_validation() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secre"));
        assert!(!ct_eq(b"secret", b"secrets"));
        assert!(!ct_eq(b"secret", b"secreX"));
        assert!(ct_eq(b"", b""));

        let auth = ShareAuth::parse("pass123").unwrap();
        let valid_b64 = encode_b64(b":pass123");
        assert!(auth.matches_header(&format!("Basic {valid_b64}")));
        assert!(auth.matches_header(&format!("\t bAsIc \t {valid_b64} \t")));

        // Scheme errors and malformed Base64 must fail cleanly.
        assert!(!auth.matches_header(&format!("Bearer {valid_b64}")));
        assert!(!auth.matches_header(&valid_b64));
        assert!(!auth.matches_header("Basic "));
        assert!(!auth.matches_header(&format!("Basic {}", encode_b64(b"nocolon"))));
        // Unpadded or trailing non-zero bits or mid-string '=' must be rejected.
        assert!(!auth.matches_header("Basic YT1i")); // "a=b" has 4 chars? No, strip padding test:
        assert!(!auth.matches_header("Basic cGFzcw")); // unpadded "pass"
        assert!(!auth.matches_header("Basic c==c"));
        assert!(!auth.matches_header("Basic cGFz!"));
        assert!(decode_base64_strict("YWI=").is_some());
        // Non-canonical trailing bits in 2-byte padded group: 'a','b' with bottom 2 bits non-zero
        assert!(decode_base64_strict("YWL=").is_none());
    }

    #[test]
    fn cli_parse_share_args_auth() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let parsed = parse_share_args(&s(&["3000", "--auth", "alice:secret"])).unwrap();
        assert_eq!(parsed.target, "3000");
        assert_eq!(parsed.auth, Some(ShareAuth::parse("alice:secret").unwrap()));

        let parsed = parse_share_args(&s(&["--auth=secret123", "--no-reserve", "--json", "web", "myapp"])).unwrap();
        assert_eq!(parsed.target, "web");
        assert_eq!(parsed.name.as_deref(), Some("myapp"));
        assert!(parsed.no_reserve && parsed.json);
        assert_eq!(parsed.auth, Some(ShareAuth::parse("secret123").unwrap()));

        assert!(parse_share_args(&s(&["3000", "--auth", ""])).is_err());
        assert!(parse_share_args(&s(&["3000", "--auth="])).is_err());
        assert!(parse_share_args(&s(&["3000", "--auth", "alice:"])).is_err());
        assert!(parse_share_args(&s(&["3000", "--auth"])).is_err());
        assert!(parse_share_args(&s(&["3000", "--unknown"])).is_err());
        assert!(USAGE.contains("--auth"));
    }

    #[test]
    fn auth_proxy_blocks_unauthenticated_before_dialing_local() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let _srv = std::thread::spawn(move || {
            for _ in listener.incoming().flatten() {
                hits_srv.fetch_add(1, Ordering::Relaxed);
            }
        });

        let mut edge = FakeEdge::start(addr, Some(ShareAuth::parse("alice:topsecret").unwrap()));
        let wrong_user = basic_header("bob", "topsecret");
        let wrong_pass = basic_header("alice", "bad");
        let valid = basic_header("alice", "topsecret");
        let bad_cases = [
            "GET /private HTTP/1.1\r\nHost: x\r\n\r\n".to_owned(),
            format!("GET /private HTTP/1.1\r\nHost: x\r\nAuthorization: {wrong_user}\r\n\r\n"),
            format!("GET /private HTTP/1.1\r\nHost: x\r\nAuthorization: {wrong_pass}\r\n\r\n"),
            "GET /private HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer tok\r\n\r\n".to_owned(),
            "GET /private HTTP/1.1\r\nHost: x\r\nAuthorization: Basic !!!\r\n\r\n".to_owned(),
            format!("GET /private HTTP/1.1\r\nHost: x\r\nAuthorization: {wrong_pass}\r\nAuthorization: {valid}\r\n\r\n"),
            format!("GET /private HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\nAuthorization: {wrong_pass}\r\n\r\n"),
        ];

        for (idx, req) in bad_cases.iter().enumerate() {
            let sid = (idx + 1) as u32;
            edge.open_stream(sid);
            edge.send_msg(Msg::Data { stream: sid, data: req.as_bytes() });
            edge.send_msg(Msg::Close { stream: sid });
            let (resp, was_reset) = edge.read_stream_to_end(sid);
            assert!(!was_reset, "case {idx}: expected clean 401 response");
            let text = std::str::from_utf8(&resp).unwrap();
            assert!(text.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "case {idx}: {text}");
            assert!(text.contains("WWW-Authenticate: Basic realm=\"Kiri Share\", charset=\"UTF-8\"\r\n"));
            assert!(text.contains("\r\nConnection: close\r\n"));
            assert!(text.ends_with("\r\n\r\nUnauthorized\n"));
            let ev = edge.next_request_event();
            assert_eq!((ev.method.as_str(), ev.path.as_str(), ev.status), ("GET", "/private", 401));
        }

        assert_eq!(hits.load(Ordering::Relaxed), 0, "local service must never receive a connection on auth failures");
    }

    #[test]
    fn auth_proxy_forwards_valid_request_strips_header_and_blocks_keepalive() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let rec_srv = received.clone();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if find_header_end(&buf).is_some() {
                        break;
                    }
                }
                rec_srv.lock().unwrap().push(buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\nok");
                // Read briefly after response to confirm any second pipelined request never reaches local.
                let mut trailing = Vec::new();
                let _ = s.set_read_timeout(Some(Duration::from_millis(120)));
                let _ = s.read_to_end(&mut trailing);
                let _ = done_tx.send(trailing);
            }
        });

        let mut edge = FakeEdge::start(addr, Some(ShareAuth::parse("secret123").unwrap()));
        // Split headers across multiple chunks, lowercase header & scheme, empty username in passcode mode,
        // keep-alive header + pipelined 2nd request without Authorization.
        let hdr = format!(
            "GET /ok HTTP/1.1\r\nHost: localhost\r\nconnection: keep-alive\r\nKeep-Alive: timeout=5\r\nX-Test: yes\r\nauthorization:   basic {}\t\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n",
            encode_b64(b":secret123")
        );
        edge.open_stream(1);
        for chunk in hdr.as_bytes().chunks(13) {
            edge.send_msg(Msg::Data { stream: 1, data: chunk });
        }
        // Send another pipelined request later on the same stream.
        edge.send_msg(Msg::Data { stream: 1, data: b"GET /second HTTP/1.1\r\nHost: localhost\r\n\r\n" });
        edge.send_msg(Msg::Close { stream: 1 });

        let (resp, was_reset) = edge.read_stream_to_end(1);
        assert!(!was_reset);
        let resp_str = std::str::from_utf8(&resp).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_str}");
        assert!(resp_str.contains("Connection: close\r\n"), "{resp_str}");
        assert!(!resp_str.to_ascii_lowercase().contains("keep-alive"), "{resp_str}");
        assert!(resp_str.ends_with("\r\n\r\nok"), "{resp_str}");

        let trailing = done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(trailing.is_empty(), "pipelined post-request bytes must never reach local: {:?}", String::from_utf8_lossy(&trailing));

        let recs = received.lock().unwrap();
        assert_eq!(recs.len(), 1);
        let req_str = std::str::from_utf8(&recs[0]).unwrap();
        assert!(!req_str.to_ascii_lowercase().contains("authorization:"), "Authorization must be stripped: {req_str}");
        assert!(!req_str.contains("secret123") && !req_str.contains(&encode_b64(b":secret123")));
        assert!(req_str.contains("Connection: close\r\n"), "{req_str}");
        assert!(req_str.contains("X-Test: yes\r\n"), "{req_str}");
        assert!(!req_str.contains("/smuggled"), "{req_str}");

        let ev = edge.next_request_event();
        assert_eq!((ev.method.as_str(), ev.path.as_str(), ev.status), ("GET", "/ok", 200));
    }

    #[test]
    fn auth_proxy_forwards_chunked_body_and_blocks_post_body_smuggling() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = Vec::new();
                let _ = s.read_to_end(&mut req);
                let _ = s.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\ndone");
                let _ = tx.send(req);
            }
        });

        let mut edge = FakeEdge::start(addr, Some(ShareAuth::parse("secret").unwrap()));
        let mut payload = format!(
            "POST /upload HTTP/1.1\r\nHost: x\r\nAuthorization: {}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-End: 1\r\n\r\n",
            basic_header("bob", "secret")
        )
        .into_bytes();
        payload.extend_from_slice(b"GET /evil HTTP/1.1\r\nHost: x\r\n\r\n");

        edge.open_stream(1);
        edge.send_msg(Msg::Data { stream: 1, data: &payload });
        let (resp, _) = edge.read_stream_to_end(1);
        assert!(std::str::from_utf8(&resp).unwrap().starts_with("HTTP/1.1 201 Created"));

        let req = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let req_str = std::str::from_utf8(&req).unwrap();
        assert!(req_str.contains("5\r\nhello\r\n0\r\nX-End: 1\r\n\r\n"), "{req_str}");
        assert!(!req_str.contains("/evil"), "post-chunked pipelined request must be blocked: {req_str}");
    }

    #[test]
    fn auth_proxy_websocket_upgrade_and_rejected_upgrade_smuggling() {
        // Case A: valid Upgrade -> 101 Switching Protocols relays raw bidirectional data.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (req_tx, req_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut incoming = listener.incoming();
            // Connection 1: genuine WebSocket 101 upgrade.
            if let Some(Ok(mut s)) = incoming.next() {
                let mut head = Vec::new();
                let mut b = [0u8; 512];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&b[..n]);
                    if find_header_end(&head).is_some() {
                        break;
                    }
                }
                let _ = req_tx.send(String::from_utf8_lossy(&head).into_owned());
                let _ = s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
                let mut msg = [0u8; 64];
                let n = s.read(&mut msg).unwrap();
                if &msg[..n] == b"ping" {
                    let _ = s.write_all(b"pong");
                }
            }
            // Connection 2: server refuses Upgrade (responds 200 OK instead of 101).
            if let Some(Ok(mut s)) = incoming.next() {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno");
                let mut rest = Vec::new();
                let _ = s.read_to_end(&mut rest);
                let _ = req_tx.send(String::from_utf8_lossy(&rest).into_owned());
            }
        });

        let mut edge = FakeEdge::start(addr, Some(ShareAuth::parse("ws-pass").unwrap()));
        // Unauthenticated WebSocket request must get 401 and zero local hits.
        edge.open_stream(1);
        edge.send_msg(Msg::Data {
            stream: 1,
            data: b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        });
        edge.send_msg(Msg::Close { stream: 1 });
        let (resp1, _) = edge.read_stream_to_end(1);
        assert!(std::str::from_utf8(&resp1).unwrap().starts_with("HTTP/1.1 401 Unauthorized"));

        // Authenticated WebSocket upgrade + bidirectional frame relay.
        let hs = format!(
            "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nAuthorization: {}\r\n\r\n",
            basic_header("", "ws-pass")
        );
        edge.open_stream(2);
        edge.send_msg(Msg::Data { stream: 2, data: hs.as_bytes() });
        let hs_resp = edge.read_until(2, b"\r\n\r\n");
        let hs_resp_str = std::str::from_utf8(&hs_resp).unwrap();
        assert!(hs_resp_str.starts_with("HTTP/1.1 101 Switching Protocols"), "{hs_resp_str}");
        assert!(hs_resp_str.contains("Connection: Upgrade\r\n"), "{hs_resp_str}");

        let seen_hs = req_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(!seen_hs.to_ascii_lowercase().contains("authorization:"), "{seen_hs}");
        assert!(seen_hs.contains("Connection: keep-alive, Upgrade\r\n"), "{seen_hs}");

        edge.send_msg(Msg::Data { stream: 2, data: b"ping" });
        let (ws_echo, _) = edge.read_stream_to_end(2);
        assert_eq!(&ws_echo, b"pong");

        // Case B: smuggling attempt where client sends Upgrade + pipelined GET /secret, server refuses with 200 OK.
        let smuggle = format!(
            "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAuthorization: {}\r\n\r\nGET /secret HTTP/1.1\r\nHost: x\r\n\r\n",
            basic_header("", "ws-pass")
        );
        edge.open_stream(3);
        edge.send_msg(Msg::Data { stream: 3, data: smuggle.as_bytes() });
        edge.send_msg(Msg::Close { stream: 3 });
        let (resp3, _) = edge.read_stream_to_end(3);
        let resp3_str = std::str::from_utf8(&resp3).unwrap();
        assert!(resp3_str.starts_with("HTTP/1.1 200 OK"));
        assert!(resp3_str.contains("Connection: close\r\n"));
        let trailing = req_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(!trailing.contains("/secret"), "rejected upgrade must block pipelined GET /secret: {trailing}");
    }

    #[test]
    fn auth_proxy_live_toggle_via_handle_resets_and_enforces() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let mut s = s;
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nopen");
            }
        });

        let mut edge = FakeEdge::start(addr, None);
        let auth_h = ShareAuthHandle { stop: edge.stop.clone() };

        // 1. Unprotected initially -> 200 OK without Authorization.
        edge.open_stream(1);
        edge.send_msg(Msg::Data { stream: 1, data: b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n" });
        edge.send_msg(Msg::Close { stream: 1 });
        let (r1, _) = edge.read_stream_to_end(1);
        assert!(std::str::from_utf8(&r1).unwrap().starts_with("HTTP/1.1 200 OK"));

        // 2. Enable protection live -> unauthenticated request gets 401.
        auth_h.set(Some(ShareAuth::parse("live-pass").unwrap()));
        edge.open_stream(2);
        edge.send_msg(Msg::Data { stream: 2, data: b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n" });
        edge.send_msg(Msg::Close { stream: 2 });
        let (r2, _) = edge.read_stream_to_end(2);
        assert!(std::str::from_utf8(&r2).unwrap().starts_with("HTTP/1.1 401 Unauthorized"));

        // 3. Disable protection live -> unauthenticated request passes again.
        auth_h.set(None);
        edge.open_stream(3);
        edge.send_msg(Msg::Data { stream: 3, data: b"GET /c HTTP/1.1\r\nHost: x\r\n\r\n" });
        edge.send_msg(Msg::Close { stream: 3 });
        let (r3, _) = edge.read_stream_to_end(3);
        assert!(std::str::from_utf8(&r3).unwrap().starts_with("HTTP/1.1 200 OK"));
    }
}

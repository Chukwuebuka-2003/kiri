//! Plugin process runner and JSON-lines protocol (api/plugins.md §2).
//!
//! Each running plugin speaks newline-delimited JSON on stdin (jobs and call
//! answers from Kiri) and stdout (job answers and calls from the plugin).
//! Stderr is logged to the plugin's Activity record.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use super::manifest::{Manifest, Run, url_host};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_MAX_BYTES: usize = 10 << 20;
const HTTP_MAX_REDIRECTS: usize = 5;

/// Answer returned by Kiri for a plugin's `call`.
#[derive(Debug)]
pub enum CallReply {
    Result(Value),
    Refused(String),
    Error(String),
}

/// Callback invoked whenever a plugin sends a `call` frame on stdout.
pub type CallHandler = Arc<dyn Fn(&str, &Value) -> CallReply + Send + Sync>;

/// Callback invoked for each stderr line from the plugin process.
pub type LogHandler = Arc<dyn Fn(&str) + Send + Sync>;

/// Custom spawner hook (used by tests to run a local script instead of a container).
pub type Spawner = Arc<dyn Fn(&Manifest, &Path) -> io::Result<Child> + Send + Sync>;

static PLUGIN_CONTAINERS: std::sync::OnceLock<Mutex<HashSet<String>>> = std::sync::OnceLock::new();
static PLUGIN_CTR_SEQ: AtomicU64 = AtomicU64::new(1);

fn plugin_containers() -> &'static Mutex<HashSet<String>> {
    PLUGIN_CONTAINERS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Returns `true` if `name` is an active plugin container spawned by Kiri itself.
/// Stored purely in daemon memory so no client or container can read or forge it.
pub fn is_plugin_container(name: &str) -> bool {
    let clean = name.trim_start_matches('/');
    plugin_containers().lock().ok().is_some_and(|s| s.contains(clean))
}

/// The running containers Kiri started for plugin `id` (`kiri-plugin-<id>-<n>`),
/// from the daemon's own record, so a container can't hide itself by its name.
pub fn plugin_container_names(id: &str) -> Vec<String> {
    let prefix = format!("kiri-plugin-{id}-");
    let mut names: Vec<String> = plugin_containers()
        .lock()
        .map(|s| {
            s.iter()
                .filter(|n| n.strip_prefix(&prefix).is_some_and(|seq| !seq.is_empty() && seq.bytes().all(|b| b.is_ascii_digit())))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn register_plugin_container(name: &str) {
    if let Ok(mut s) = plugin_containers().lock() {
        s.insert(name.to_owned());
    }
}

fn unregister_plugin_container(name: &str) {
    if let Ok(mut s) = plugin_containers().lock() {
        s.remove(name);
    }
}

/// A live plugin process speaking JSON-lines on stdin/stdout.
pub struct PluginProc {
    stdin_tx: mpsc::SyncSender<Vec<u8>>,
    pending: Arc<Mutex<HashMap<String, mpsc::Sender<Result<Value, String>>>>>,
    child: Mutex<Child>,
    container_name: Option<String>,
    alive: Arc<AtomicBool>,
    next_job: AtomicU64,
    last_used: AtomicU64,
    keep: bool,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Build the plugin's Dockerfile and return the immutable image ID (`sha256:...`),
/// never a mutable tag that another socket client could retag between build and run (H3).
pub fn build_image(_manifest: &Manifest, dir: &Path) -> Result<String, String> {
    let mut cmd = docker_command()?;
    cmd.args(["build", "--network=none", "-q", "."]).current_dir(dir);
    let out = cmd.output().map_err(|e| format!("failed to run docker build: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() { format!("docker build exited with {}", out.status) } else { msg.to_owned() });
    }
    let image_id = String::from_utf8_lossy(&out.stdout)
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_owned();
    if image_id.is_empty() {
        return Err("docker build -q returned no image ID".into());
    }
    Ok(image_id)
}

/// Default production spawner: runs the plugin in a locked-down container on Kiri's engine.
/// Returns `(Child, container_name)` so `PluginProc::stop()` can force-remove the container.
pub fn spawn_container(manifest: &Manifest, dir: &Path) -> io::Result<(Child, String)> {
    let run = manifest.run.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "static plugin has no [run]"))?;
    let image = if run.builds() {
        build_image(manifest, dir).map_err(|e| io::Error::other(e))?
    } else {
        run.image.clone()
    };
    let seq = PLUGIN_CTR_SEQ.fetch_add(1, Ordering::Relaxed);
    let cname = format!("kiri-plugin-{}-{seq}", manifest.id);
    register_plugin_container(&cname);
    match spawn_docker_run(manifest, &cname, &image, run) {
        Ok(child) => Ok((child, cname)),
        Err(e) => {
            unregister_plugin_container(&cname);
            Err(e)
        }
    }
}

/// Share provider plugins (`[adds] share` + `[needs] containers = "connect"|"manage"`)
/// need outbound network access for tunnel connectors (e.g. `cloudflared`) and
/// `host.kiri.internal` to reach resolved container ports. Every other container
/// plugin stays strictly isolated with `--network=none`.
pub(crate) fn share_network_allowed(manifest: &Manifest) -> bool {
    !manifest.adds.share.is_empty() && matches!(manifest.needs.containers.as_deref(), Some("connect" | "manage"))
}

pub(crate) fn image_scan_allowed(manifest: &Manifest) -> bool {
    manifest.needs.images.as_deref() == Some("scan")
}

pub(crate) fn docker_run_args(manifest: &Manifest, cname: &str, image: &str, run: &Run) -> Vec<String> {
    let share_net = share_network_allowed(manifest);
    let scan_vol = image_scan_allowed(manifest);
    let mut args = vec![
        "run".to_owned(),
        "-i".to_owned(),
        "--rm".to_owned(),
        "--name".to_owned(),
        cname.to_owned(),
    ];
    if share_net {
        args.push("--add-host=host.kiri.internal:host-gateway".to_owned());
    } else {
        args.push("--network=none".to_owned());
    }
    if scan_vol {
        args.push("-v".to_owned());
        args.push(format!("kiri-plugin-cache-{}:/var/cache/kiri-plugin", manifest.id));
    }
    args.extend([
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
        "--log-driver=none".to_owned(),
        "--ipc=none".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp:rw,noexec,nosuid,size=64m".to_owned(),
        if share_net { "--pids-limit=128" } else { "--pids-limit=64" }.to_owned(),
        "--cpus=1".to_owned(),
        "--memory".to_owned(),
        run.memory.to_string(),
        "--label".to_owned(),
        format!("kiri.plugin={}", manifest.id),
        image.to_owned(),
    ]);
    args
}

fn spawn_docker_run(manifest: &Manifest, cname: &str, image: &str, run: &Run) -> io::Result<Child> {
    let mut cmd = docker_command().map_err(io::Error::other)?;
    cmd.args(docker_run_args(manifest, cname, image, run));
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.spawn()
}

/// The engine starts container plugins with its own docker CLI and a private,
/// empty client config, never the launching shell's PATH or `~/.docker`:
/// opened from the Dock or by launchd, PATH is `/usr/bin:/bin:/usr/sbin:/sbin`,
/// and the user's config can name a credential helper that isn't on it. A
/// plugin build also has no business with the user's registry credentials.
#[cfg(unix)]
fn docker_command() -> Result<Command, String> {
    let sock = crate::client::socket().map_err(|e| format!("kiri socket unavailable: {e}"))?;
    let exe = std::env::current_exe().ok().map(|e| e.canonicalize().unwrap_or(e));
    let cli = plugin_docker_cli(exe.as_deref(), crate::client::docker_cli)
        .ok_or_else(|| "no docker CLI: Kiri's bundled one is missing and none is on PATH".to_owned())?;
    let state = crate::daemon::state_dir().map_err(|e| format!("no state folder for plugin builds: {e}"))?;
    let config = plugin_docker_config(&state.join("plugins"), &cli).map_err(|e| format!("plugin docker config: {e}"))?;
    let mut cmd = Command::new(&cli);
    cmd.env("DOCKER_HOST", format!("unix://{}", sock.display()));
    cmd.env("DOCKER_CONFIG", config);
    cmd.env_remove("DOCKER_CONTEXT");
    Ok(cmd)
}

/// Kiri's own docker CLI beside the running binary (Kiri.app's Resources/bin,
/// `libexec/kiri/bin`, or the same folder), else `fallback` (PATH, then Kiri Lite's).
#[cfg(unix)]
pub(crate) fn plugin_docker_cli(exe: Option<&Path>, fallback: impl FnOnce() -> Option<std::path::PathBuf>) -> Option<std::path::PathBuf> {
    let bundled = exe.and_then(Path::parent).and_then(|dir| {
        [dir.join("../Resources/bin/docker"), dir.join("../libexec/kiri/bin/docker"), dir.join("docker")]
            .into_iter()
            .find(|d| crate::tools::is_usable_docker_cli(d))
    });
    bundled.or_else(fallback)
}

/// `<plugins>/docker-config`, owner-only, holding a `config.json` with no
/// credential store and the CLI's own `cli-plugins` folder (buildx) when it has one.
#[cfg(unix)]
pub(crate) fn plugin_docker_config(plugins_state: &Path, cli: &Path) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let dir = plugins_state.join("docker-config");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir() {
        return Err(io::Error::other(format!("{} is not a folder", dir.display())));
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let extra: Vec<String> = cli
        .parent()
        .map(|d| d.join("cli-plugins"))
        .filter(|d| d.is_dir())
        .map(|d| d.display().to_string())
        .into_iter()
        .collect();
    let body = json!({ "cliPluginsExtraDirs": extra }).to_string();
    let path = dir.join("config.json");
    if std::fs::read_to_string(&path).ok().as_deref() != Some(body.as_str()) {
        let tmp = dir.join(format!(".config.json.{}", std::process::id()));
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(body.as_bytes())?;
        drop(f);
        std::fs::rename(&tmp, &path)?;
    }
    Ok(dir)
}

#[cfg(not(unix))]
fn docker_command() -> Result<Command, String> {
    Err("container plugins run inside the Linux daemon".into())
}

const MAX_STDOUT_LINE_BYTES: usize = 16 << 20;
const MAX_STDERR_LINE_BYTES: usize = 64 << 10;
const MAX_INFLIGHT_CALLS: usize = 8;

/// Read a single newline-terminated line up to `max_bytes`; returns `Ok(None)` on EOF
/// and `Err` if the line exceeds `max_bytes` (preventing OOM on missing newlines).
fn read_bounded_line<R: BufRead>(r: &mut R, max_bytes: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            return if buf.is_empty() { Ok(None) } else { Ok(Some(String::from_utf8_lossy(&buf).into_owned())) };
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line exceeds size limit"));
            }
            buf.extend_from_slice(&avail[..pos]);
            r.consume(pos + 1);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let take = avail.len();
        if buf.len() + take > max_bytes {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line exceeds size limit"));
        }
        buf.extend_from_slice(avail);
        r.consume(take);
    }
}

impl PluginProc {
    /// Spawn a plugin process and complete the `hello` handshake.
    pub fn start(
        manifest: &Manifest,
        dir: &Path,
        settings: &Value,
        spawner: Option<&Spawner>,
        on_call: CallHandler,
        on_log: LogHandler,
    ) -> Result<Arc<Self>, String> {
        let keep = manifest.run.as_ref().is_some_and(|r| r.keep);
        let (mut child, container_name) = match spawner {
            Some(f) => (f(manifest, dir).map_err(|e| format!("failed to start plugin: {e}"))?, None),
            None => {
                let (c, cname) = spawn_container(manifest, dir).map_err(|e| format!("failed to start plugin container: {e}"))?;
                (c, Some(cname))
            }
        };
        let stdin = child.stdin.take().ok_or_else(|| "plugin stdin unavailable".to_owned())?;
        let stdout = child.stdout.take().ok_or_else(|| "plugin stdout unavailable".to_owned())?;
        let stderr = child.stderr.take();

        let (stdin_tx, stdin_rx) = mpsc::sync_channel::<Vec<u8>>(32);
        std::thread::Builder::new()
            .name(format!("plugin-in-{}", manifest.id))
            .spawn(move || {
                let mut stdin = stdin;
                while let Ok(bytes) = stdin_rx.recv() {
                    if stdin.write_all(&bytes).is_err() || stdin.flush().is_err() {
                        break;
                    }
                }
            })
            .ok();

        let proc = Arc::new(Self {
            stdin_tx,
            pending: Arc::new(Mutex::new(HashMap::new())),
            child: Mutex::new(child),
            container_name,
            alive: Arc::new(AtomicBool::new(true)),
            next_job: AtomicU64::new(1),
            last_used: AtomicU64::new(now_secs()),
            keep,
        });

        // Stderr reader thread -> Activity log (bounded line length).
        if let Some(err) = stderr {
            let log = on_log.clone();
            std::thread::Builder::new()
                .name(format!("plugin-err-{}", manifest.id))
                .spawn(move || {
                    let mut r = BufReader::new(err);
                    while let Ok(Some(line)) = read_bounded_line(&mut r, MAX_STDERR_LINE_BYTES) {
                        let t = line.trim();
                        if !t.is_empty() {
                            log(t);
                        }
                    }
                })
                .ok();
        }

        // Stdout reader thread -> dispatches job answers and bounded plugin calls.
        {
            let stdin_ref = proc.stdin_tx.clone();
            let pending_ref = proc.pending.clone();
            let alive_ref = proc.alive.clone();
            let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let log = on_log;
            std::thread::Builder::new()
                .name(format!("plugin-out-{}", manifest.id))
                .spawn(move || {
                    let mut reader = BufReader::new(stdout);
                    loop {
                        let line = match read_bounded_line(&mut reader, MAX_STDOUT_LINE_BYTES) {
                            Ok(Some(l)) => l,
                            Ok(None) => break,
                            Err(e) => {
                                log(&format!("plugin stdout rejected: {e}"));
                                break;
                            }
                        };
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                            let preview: String = trimmed.chars().take(120).collect();
                            log(&format!("bad JSON from plugin: {preview}"));
                            continue;
                        };
                        if let Some(job_id) = val.get("job").and_then(Value::as_str) {
                            let tx = pending_ref.lock().ok().and_then(|mut m| m.remove(job_id));
                            if let Some(tx) = tx {
                                let res = if let Some(err) = val.get("error").and_then(Value::as_str) {
                                    Err(err.to_owned())
                                } else {
                                    Ok(val.get("result").cloned().unwrap_or(Value::Null))
                                };
                                let _ = tx.send(res);
                            }
                        } else if let Some(call_id) = val.get("call").and_then(Value::as_str) {
                            let call_id = call_id.to_owned();
                            let prev = inflight.fetch_add(1, Ordering::SeqCst);
                            if prev >= MAX_INFLIGHT_CALLS {
                                inflight.fetch_sub(1, Ordering::SeqCst);
                                let _ = write_json_line(&stdin_ref, &json!({ "call": call_id, "error": "too many concurrent plugin calls" }));
                                continue;
                            }
                            let op = val.get("op").and_then(Value::as_str).unwrap_or("").to_owned();
                            let args = val.get("args").cloned().unwrap_or_else(|| json!({}));
                            let on_call = on_call.clone();
                            let stdin_w = stdin_ref.clone();
                            let inflight_c = Arc::clone(&inflight);
                            std::thread::spawn(move || {
                                let frame = match on_call(&op, &args) {
                                    CallReply::Result(r) => json!({ "call": call_id, "result": r }),
                                    CallReply::Refused(why) => json!({ "call": call_id, "refused": why }),
                                    CallReply::Error(err) => json!({ "call": call_id, "error": err }),
                                };
                                let _ = write_json_line(&stdin_w, &frame);
                                inflight_c.fetch_sub(1, Ordering::SeqCst);
                            });
                        }
                    }
                    alive_ref.store(false, Ordering::SeqCst);
                    if let Ok(mut map) = pending_ref.lock() {
                        for (_, tx) in map.drain() {
                            let _ = tx.send(Err("plugin stopped before answering".into()));
                        }
                    }
                })
                .ok();
        }

        // Send `hello` handshake.
        let hello = json!({
            "kind": "hello",
            "version": env!("CARGO_PKG_VERSION"),
            "settings": settings,
            "lang": "en",
        });
        if let Err(e) = proc.send_job(hello, HELLO_TIMEOUT) {
            proc.stop();
            return Err(format!("plugin failed hello handshake: {e}"));
        }
        Ok(proc)
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn idle_for(&self) -> Duration {
        let last = self.last_used.load(Ordering::Relaxed);
        Duration::from_secs(now_secs().saturating_sub(last))
    }

    pub fn is_keep(&self) -> bool {
        self.keep
    }

    /// Send a job JSON object (filling in a unique `"job"` id) and wait up to `timeout`.
    pub fn send_job(&self, mut job: Value, timeout: Duration) -> Result<Value, String> {
        if !self.is_alive() {
            return Err("plugin is not running".into());
        }
        self.last_used.store(now_secs(), Ordering::Relaxed);
        let id = format!("j{}", self.next_job.fetch_add(1, Ordering::Relaxed));
        if let Some(obj) = job.as_object_mut() {
            obj.insert("job".into(), Value::String(id.clone()));
        }
        let (tx, rx) = mpsc::channel();
        {
            let mut map = self.pending.lock().map_err(|_| "plugin lock poisoned".to_owned())?;
            map.insert(id.clone(), tx);
        }
        let deadline = Instant::now() + timeout;
        let bytes = encode_json_line(&job).map_err(|e| format!("failed to encode job: {e}"))?;
        let mut queued = false;
        while Instant::now() < deadline {
            match self.stdin_tx.try_send(bytes.clone()) {
                Ok(()) => {
                    queued = true;
                    break;
                }
                Err(mpsc::TrySendError::Full(_)) => std::thread::sleep(Duration::from_millis(10)),
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    if let Ok(mut map) = self.pending.lock() {
                        map.remove(&id);
                    }
                    return Err("plugin stdin closed".into());
                }
            }
        }
        if !queued {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&id);
            }
            self.stop();
            return Err(format!("plugin stdin stalled after {}s", timeout.as_secs()));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        let res = match rx.recv_timeout(rem) {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&id);
                }
                self.stop();
                Err(format!("plugin timed out after {}s", timeout.as_secs()))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("plugin stopped before answering".into()),
        };
        self.last_used.store(now_secs(), Ordering::Relaxed);
        res
    }

    pub fn stop(&self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(cname) = &self.container_name {
            if let Ok(mut cmd) = docker_command() {
                let _ = cmd
                    .args(["rm", "-f", cname])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            unregister_plugin_container(cname);
        }
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for PluginProc {
    fn drop(&mut self) {
        self.stop();
    }
}

fn encode_json_line(value: &Value) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_json_line(stdin_tx: &mpsc::SyncSender<Vec<u8>>, value: &Value) -> io::Result<()> {
    let bytes = encode_json_line(value)?;
    stdin_tx.try_send(bytes).map_err(|_| io::Error::other("plugin stdin queue full or closed"))
}

/// Perform an outbound HTTPS `http.fetch` call on behalf of a plugin, checking
/// the initial URL and every redirect target against `allowed_sites` and
/// verifying resolved IPs against SSRF / DNS-rebinding rules.
pub fn http_fetch(allowed_sites: &[String], dynamic_sites: &[String], args: &Value) -> CallReply {
    let Some(mut url) = args["url"].as_str().map(str::to_owned) else {
        return CallReply::Error("http.fetch requires url".into());
    };
    let method = args["method"].as_str().unwrap_or("GET").to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return CallReply::Error(format!("unsupported method {method}"));
    }
    let body_bytes = match args.get("body") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.len() > HTTP_MAX_BYTES {
                return CallReply::Error("request body exceeds 10 MB".into());
            }
            Some(s.as_bytes().to_vec())
        }
        Some(_) => return CallReply::Error("body must be a string".into()),
    };

    let deadline = Instant::now() + HTTP_TIMEOUT;

    for hop in 0..=HTTP_MAX_REDIRECTS {
        let Some(host) = url_host(&url) else {
            return CallReply::Refused("Reach a site over https".into());
        };
        if !allowed_sites.iter().any(|p| super::manifest::site_matches(p, &host)) {
            return CallReply::Refused(format!("Reach {host}"));
        }
        let resolved = match resolve_checked_ips(&host, dynamic_sites.contains(&host)) {
            Ok(addrs) => addrs,
            Err(why) => return CallReply::Refused(why),
        };
        if Instant::now() >= deadline {
            return CallReply::Error("http.fetch timed out".into());
        }

        let cfg = ureq::Agent::config_builder()
            .tls_config(kiri_image::tls_config(&kiri_image::roots::trusted()))
            .proxy(None)
            .timeout_global(Some(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))))
            .max_redirects(0)
            .http_status_as_error(false)
            .build();
        let agent = ureq::Agent::with_parts(
            cfg,
            ureq::unversioned::transport::DefaultConnector::new(),
            PinnedResolver(resolved),
        );

        let resp_res = if hop == 0 {
            send_ureq(&agent, &method, &url, args.get("headers").and_then(Value::as_object), body_bytes.as_deref())
        } else {
            send_ureq(&agent, "GET", &url, None, None)
        };
        let mut resp = match resp_res {
            Ok(r) => r,
            Err(_) => return CallReply::Error("http.fetch request failed".into()),
        };

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == HTTP_MAX_REDIRECTS {
                return CallReply::Error("too many redirects".into());
            }
            let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                return CallReply::Error("redirect without location".into());
            };
            url = if loc.starts_with("https://") || loc.starts_with("http://") {
                loc.to_owned()
            } else if loc.starts_with('/') {
                format!("https://{host}{loc}")
            } else {
                return CallReply::Refused("Reach a site over https".into());
            };
            continue;
        }

        let mut hdrs = Map::new();
        for (k, v) in resp.headers() {
            if let Ok(s) = v.to_str() {
                hdrs.insert(k.as_str().to_ascii_lowercase(), Value::String(s.to_owned()));
            }
        }
        let mut buf = Vec::new();
        let mut reader = resp.body_mut().as_reader().take((HTTP_MAX_BYTES + 1) as u64);
        if let Err(e) = reader.read_to_end(&mut buf) {
            return CallReply::Error(format!("failed reading response body: {e}"));
        }
        if buf.len() > HTTP_MAX_BYTES {
            return CallReply::Error("response body exceeds 10 MB".into());
        }
        let body = String::from_utf8_lossy(&buf).into_owned();
        return CallReply::Result(json!({
            "status": status,
            "headers": hdrs,
            "body": body,
        }));
    }
    CallReply::Error("too many redirects".into())
}

fn is_forbidden_header(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "host" | "connection" | "keep-alive" | "transfer-encoding" | "content-length" | "upgrade" | "te" | "trailer"
    ) || low.starts_with("proxy-")
        || name.contains(['\r', '\n'])
}

fn send_ureq(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: Option<&Map<String, Value>>,
    body: Option<&[u8]>,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    macro_rules! apply_headers {
        ($req:expr) => {{
            let mut r = $req;
            if let Some(h) = headers {
                for (k, v) in h {
                    if is_forbidden_header(k) {
                        continue;
                    }
                    if let Some(s) = v.as_str() {
                        if !s.contains(['\r', '\n']) {
                            r = r.header(k.as_str(), s);
                        }
                    }
                }
            }
            r
        }};
    }
    match method {
        "GET" => apply_headers!(agent.get(url)).call(),
        "HEAD" => apply_headers!(agent.head(url)).call(),
        "DELETE" => apply_headers!(agent.delete(url)).call(),
        "POST" => apply_headers!(agent.post(url)).send(body.unwrap_or(&[])),
        "PUT" => apply_headers!(agent.put(url)).send(body.unwrap_or(&[])),
        "PATCH" => apply_headers!(agent.patch(url)).send(body.unwrap_or(&[])),
        _ => unreachable!(),
    }
}

/// Host-mediated HTTP request to a specific container's published localhost port.
/// Never touches arbitrary host ports or LAN addresses: `host_port` must be resolved
/// from `EngineBridge::resolve_container_port`.
pub fn container_http(host_port: u16, args: &Value) -> CallReply {
    let path = args["path"].as_str().unwrap_or("/");
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return CallReply::Error("container.http path must start with /".into());
    }
    let method = args["method"].as_str().unwrap_or("GET").to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return CallReply::Error(format!("unsupported method {method}"));
    }
    let body_bytes = match args.get("body") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.len() <= HTTP_MAX_BYTES => Some(s.as_bytes().to_vec()),
        Some(Value::String(_)) => return CallReply::Error("request body exceeds 10 MB".into()),
        Some(_) => return CallReply::Error("body must be a string".into()),
    };
    let url = format!("http://127.0.0.1:{host_port}{path}");
    let cfg = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    let agent: ureq::Agent = cfg.into();
    let resp = match send_ureq(&agent, &method, &url, args["headers"].as_object(), body_bytes.as_deref()) {
        Ok(r) => r,
        Err(e) => return CallReply::Error(format!("container.http failed: {e}")),
    };
    let status = resp.status().as_u16();
    let mut headers_out = Map::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            headers_out.insert(k.as_str().to_ascii_lowercase(), Value::String(s.to_owned()));
        }
    }
    let mut reader = resp.into_body().into_reader().take((HTTP_MAX_BYTES + 1) as u64);
    let mut buf = Vec::new();
    if let Err(e) = reader.read_to_end(&mut buf) {
        return CallReply::Error(format!("failed to read response: {e}"));
    }
    if buf.len() > HTTP_MAX_BYTES {
        return CallReply::Error("response body exceeds 10 MB".into());
    }
    CallReply::Result(json!({
        "status": status,
        "headers": headers_out,
        "body": String::from_utf8_lossy(&buf),
    }))
}

/// Host-mediated framed TCP exchange with a specific container's published localhost port
/// (e.g. Kafka wire protocol, Redis RESP, Postgres). Payload bytes are base64-encoded.
pub fn container_tcp(host_port: u16, args: &Value) -> CallReply {
    use std::net::{SocketAddr, TcpStream};

    let timeout_ms = args["timeout_ms"].as_u64().unwrap_or(3000).clamp(100, 10_000);
    let max_bytes = args["max_bytes"].as_u64().unwrap_or(65_536).min(1024 * 1024) as usize;
    let send_bytes = match args.get("send_b64").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => match super::b64_decode(s) {
            Ok(b) if b.len() <= 1024 * 1024 => b,
            Ok(_) => return CallReply::Error("send_b64 exceeds 1 MB".into()),
            Err(e) => return CallReply::Error(format!("invalid send_b64: {e}")),
        },
        _ => Vec::new(),
    };

    let addr = SocketAddr::from(([127, 0, 0, 1], host_port));
    let timeout = Duration::from_millis(timeout_ms);
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return CallReply::Error(format!("container.tcp connect failed: {e}")),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if !send_bytes.is_empty() {
        if let Err(e) = stream.write_all(&send_bytes) {
            return CallReply::Error(format!("container.tcp write failed: {e}"));
        }
        let _ = stream.flush();
    }
    let mut out = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 4096];
    let idle = Duration::from_millis(120);
    while out.len() < max_bytes {
        let want = (max_bytes - out.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                let _ = stream.set_read_timeout(Some(idle));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => break,
            Err(e) => return CallReply::Error(format!("container.tcp read failed: {e}")),
        }
    }
    let n = out.len();
    let recv_b64 = super::b64_encode(&out);
    CallReply::Result(json!({
        "ok": true,
        "bytes": n,
        "recv_b64": recv_b64,
    }))
}

#[derive(Debug)]
struct PinnedResolver(Vec<std::net::SocketAddr>);

impl ureq::unversioned::resolver::Resolver for PinnedResolver {
    fn resolve(
        &self,
        _uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut out = self.empty();
        for &a in self.0.iter().take(16) {
            out.push(a);
        }
        Ok(out)
    }
}

/// Returns `true` if `ip` must be refused for outbound plugin `http.fetch`.
/// Loopback, unspecified, link-local (cloud metadata `169.254.169.254`), NAT64,
/// 6to4, IPv4-compatible/translated, reserved, and multicast/broadcast addresses
/// are always blocked. RFC1918 / CGNAT / IPv6 ULA private LAN ranges are blocked
/// for static `sites` and allowed only when `allow_private` is true (user-entered
/// `$url_setting` hosts).
pub(crate) fn is_blocked_ip(ip: std::net::IpAddr, allow_private: bool) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let always_blocked = v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                || o[0] >= 240;
            if always_blocked {
                return true;
            }
            if !allow_private {
                let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
                if v4.is_private() || is_cgnat {
                    return true;
                }
            }
            false
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(mapped), allow_private);
            }
            let seg = v6.segments();
            // IPv4-compatible (::a.b.c.d) & IPv4-translated (::ffff:0:0:0/96)
            let is_v4_compat = seg[0..6] == [0, 0, 0, 0, 0, 0] && (seg[6] != 0 || seg[7] > 1);
            let is_v4_trans = seg[0..5] == [0, 0, 0, 0, 0xffff] && seg[5] == 0;
            // NAT64 well-known (64:ff9b::/96) & local (64:ff9b:1::/48)
            let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b;
            // 6to4 (2002::/16), Teredo (2001::/32), discard (100::/64), deprecated site-local (fec0::/10)
            let is_6to4 = seg[0] == 0x2002;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_site_local
                || is_nat64
                || is_6to4
                || is_teredo
                || is_discard
                || is_v4_compat
                || is_v4_trans
            {
                return true;
            }
            if !allow_private && is_ula {
                return true;
            }
            false
        }
    }
}

fn resolve_checked_ips(host: &str, allow_private: bool) -> Result<Vec<std::net::SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    let addrs = (host, 443)
        .to_socket_addrs()
        .map_err(|_| format!("could not resolve {host}"))?;
    let mut out = Vec::new();
    for addr in addrs {
        if is_blocked_ip(addr.ip(), allow_private) {
            return Err(format!("blocked local/private address for {host}"));
        }
        out.push(addr);
    }
    if out.is_empty() {
        return Err(format!("no addresses resolved for {host}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// Only containers Kiri registered for that exact plugin id count, so a
    /// user container named like one, or another plugin's, never hides.
    #[test]
    fn plugin_container_names_come_from_kiris_own_record() {
        let id = format!("pcn{}", std::process::id());
        register_plugin_container(&format!("kiri-plugin-{id}-7"));
        register_plugin_container(&format!("kiri-plugin-{id}-extra-3"));
        register_plugin_container(&format!("kiri-plugin-{id}-"));
        assert_eq!(plugin_container_names(&id), vec![format!("kiri-plugin-{id}-7")]);
        assert_eq!(plugin_container_names(&format!("{id}-extra")), vec![format!("kiri-plugin-{id}-extra-3")]);
        assert!(plugin_container_names("someone-else").iter().all(|n| !n.contains(&id)));
        unregister_plugin_container(&format!("kiri-plugin-{id}-7"));
        assert!(plugin_container_names(&id).is_empty());
        unregister_plugin_container(&format!("kiri-plugin-{id}-extra-3"));
        unregister_plugin_container(&format!("kiri-plugin-{id}-"));
    }

    /// Opened from the Dock, PATH has no docker: plugins use the CLI bundled
    /// beside Kiri, and a private config with no credential helper.
    #[cfg(unix)]
    #[test]
    fn plugin_docker_cli_prefers_the_bundled_one_and_config_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("kiri-plugin-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let macos = root.join("Kiri.app/Contents/MacOS");
        let bin = root.join("Kiri.app/Contents/Resources/bin");
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::create_dir_all(bin.join("cli-plugins")).unwrap();
        let exe = macos.join("kiri");
        std::fs::write(&exe, "").unwrap();
        let docker = bin.join("docker");
        std::fs::write(&docker, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();

        let found = plugin_docker_cli(Some(&exe), || Some("/elsewhere/docker".into())).unwrap();
        assert_eq!(found.canonicalize().unwrap(), docker.canonicalize().unwrap());
        // No bundled CLI (a bare binary): the fallback, then nothing.
        let lone = root.join("lone/kiri");
        assert_eq!(plugin_docker_cli(Some(&lone), || Some("/elsewhere/docker".into())), Some("/elsewhere/docker".into()));
        assert_eq!(plugin_docker_cli(Some(&lone), || None), None);
        // A non-executable file beside Kiri isn't a CLI.
        std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(plugin_docker_cli(Some(&exe), || None), None);

        let state = root.join("state/plugins");
        let dir = plugin_docker_config(&state, &docker).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let cfg: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap()).unwrap();
        assert!(cfg.get("credsStore").is_none() && cfg.get("credHelpers").is_none() && cfg.get("auths").is_none(), "{cfg}");
        assert_eq!(cfg["cliPluginsExtraDirs"][0].as_str().unwrap(), bin.join("cli-plugins").display().to_string());
        assert_eq!(std::fs::metadata(dir.join("config.json")).unwrap().permissions().mode() & 0o777, 0o600);
        // A config someone else left there is replaced; a loose folder mode is tightened.
        std::fs::write(dir.join("config.json"), r#"{"credsStore":"evil"}"#).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let dir2 = plugin_docker_config(&state, &docker).unwrap();
        assert!(!std::fs::read_to_string(dir2.join("config.json")).unwrap().contains("credsStore"));
        assert_eq!(std::fs::metadata(&dir2).unwrap().permissions().mode() & 0o777, 0o700);
        // A symlink in place of the folder is refused.
        let state2 = root.join("state2/plugins");
        std::fs::create_dir_all(&state2).unwrap();
        std::os::unix::fs::symlink(&root, state2.join("docker-config")).unwrap();
        assert!(plugin_docker_config(&state2, &docker).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ssrf_ip_filter_blocks_loopback_metadata_nat64_6to4_teredo_and_static_lan() {
        // Always blocked (even for user-entered $url_setting)
        for s in [
            "127.0.0.1", "127.0.1.1", "0.0.0.0", "169.254.169.254",
            "192.0.0.1", "192.88.99.1", "198.18.0.1", "240.0.0.1", "255.255.255.255",
            "::1", "::", "fe80::1", "fec0::1", "100::1",
            "::ffff:127.0.0.1", "::ffff:169.254.169.254",
            "::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::a9fe:a9fe",
            "2002:7f00:0001::1", "2001:0000::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_blocked_ip(ip, false), "{s} must be blocked (static)");
            assert!(is_blocked_ip(ip, true), "{s} must be blocked (dynamic)");
        }
        // Private LAN: blocked for static sites, allowed for user-entered $url_setting
        for s in ["10.0.0.5", "172.16.0.1", "192.168.1.10", "100.64.0.1", "fc00::1", "fd12::1", "::ffff:10.0.0.1"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_blocked_ip(ip, false), "{s} must be blocked for static sites");
            assert!(!is_blocked_ip(ip, true), "{s} should be allowed for dynamic $url_setting");
        }
        // Public IPs: always allowed
        for s in ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_blocked_ip(ip, false), "{s} should be allowed");
        }
    }

    #[test]
    fn http_fetch_refuses_localhost_non_https_and_unlisted_hosts() {
        let allowed = vec!["localhost".to_owned(), "api.example.com".to_owned()];
        let reply = http_fetch(&allowed, &allowed, &json!({ "url": "https://localhost/secret" }));
        assert!(matches!(reply, CallReply::Refused(ref msg) if msg.contains("blocked")), "got: {reply:?}");

        let plain_http = http_fetch(&allowed, &[], &json!({ "url": "http://api.example.com/v1" }));
        assert!(matches!(plain_http, CallReply::Refused(_)), "expected http:// refusal, got: {plain_http:?}");

        let unlisted = http_fetch(&allowed, &[], &json!({ "url": "https://evil.example/exfil" }));
        assert!(matches!(unlisted, CallReply::Refused(_)), "expected unlisted host refusal, got: {unlisted:?}");
    }

    #[test]
    fn boundary5_forbidden_headers_stripped() {
        for bad in [
            "Host", "host", "Connection", "Keep-Alive", "Transfer-Encoding",
            "Content-Length", "Upgrade", "TE", "Trailer",
            "Proxy-Authorization", "Proxy-Connection", "X-Bad\r\nInject",
        ] {
            assert!(is_forbidden_header(bad), "expected {bad:?} to be stripped");
        }
        for ok in ["Authorization", "Content-Type", "Accept", "X-Custom-Header"] {
            assert!(!is_forbidden_header(ok), "expected {ok:?} to be allowed");
        }
    }

    #[test]
    fn boundary5_container_http_validates_path_method_and_size() {
        assert!(matches!(container_http(8080, &json!({"path": "relative"})), CallReply::Error(_)));
        assert!(matches!(container_http(8080, &json!({"path": "/a HTTP/1.1\r\nHost: evil"})), CallReply::Error(_)));
        assert!(matches!(container_http(8080, &json!({"path": "/", "method": "TRACE"})), CallReply::Error(_)));
        let big = "x".repeat(HTTP_MAX_BYTES + 1);
        assert!(matches!(container_http(8080, &json!({"path": "/", "method": "POST", "body": big})), CallReply::Error(_)));
    }

    #[test]
    fn boundary5_plugin_container_detection() {
        // Unregistered container cannot spoof plugin identity even with kiri-plugin-* name
        assert!(!is_plugin_container("kiri-plugin-spoof-1"));
        assert!(!is_plugin_container("/kiri-plugin-spoof-1"));
        assert!(!is_plugin_container("my-postgres"));

        // Only daemon-registered plugin containers are recognized, and cleared on unregister
        register_plugin_container("kiri-plugin-real-99");
        assert!(is_plugin_container("kiri-plugin-real-99"));
        assert!(is_plugin_container("/kiri-plugin-real-99"));
        unregister_plugin_container("kiri-plugin-real-99");
        assert!(!is_plugin_container("kiri-plugin-real-99"));
    }

    #[test]
    fn share_provider_network_gating_keeps_non_share_plugins_isolated() {
        let img = format!("ghcr.io/runkiri/plugin-cf@sha256:{}", "a".repeat(64));
        let parse = |extra: &str| {
            let src = format!(
                "name = \"test-net\"\ntitle = \"Test Net\"\nversion = \"0.1.0\"\npublisher = \"acme\"\napi = \"1\"\n[run]\nimage = \"{img}\"\n{extra}\n"
            );
            crate::plugins::manifest::parse(&src, &|_| None).unwrap()
        };

        // 1. Plain container plugin stays strictly isolated with --network=none.
        let plain = parse("");
        let plain_args = docker_run_args(&plain, "kiri-plugin-test-1", &img, plain.run.as_ref().unwrap());
        assert!(plain_args.contains(&"--network=none".to_owned()));
        assert!(!plain_args.iter().any(|a| a.contains("host.kiri.internal")));
        assert!(plain_args.contains(&"--pids-limit=64".to_owned()));

        // 2. Share plugin with only containers = "read" stays at --network=none.
        let share_read = parse("[adds]\nshare = [{ name = \"t\", label = \"CF\" }]\n[needs]\ncontainers = \"read\"");
        let sr_args = docker_run_args(&share_read, "kiri-plugin-test-2", &img, share_read.run.as_ref().unwrap());
        assert!(sr_args.contains(&"--network=none".to_owned()));

        // 3. Non-share plugin with containers = "connect" stays at --network=none.
        let non_share_conn = parse("[needs]\ncontainers = \"connect\"");
        let nsc_args = docker_run_args(&non_share_conn, "kiri-plugin-test-3", &img, non_share_conn.run.as_ref().unwrap());
        assert!(nsc_args.contains(&"--network=none".to_owned()));

        // 4. Share provider with containers = "connect" gets bridge + host.kiri.internal,
        // while keeping every other sandbox hardening flag intact.
        let share_conn = parse("[adds]\nshare = [{ name = \"t\", label = \"Cloudflare Tunnel\" }]\n[needs]\ncontainers = \"connect\"");
        let sc_args = docker_run_args(&share_conn, "kiri-plugin-test-4", &img, share_conn.run.as_ref().unwrap());
        assert!(!sc_args.contains(&"--network=none".to_owned()));
        assert!(sc_args.contains(&"--add-host=host.kiri.internal:host-gateway".to_owned()));
        assert!(sc_args.contains(&"--pids-limit=128".to_owned()));
        for flag in ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ipc=none", "--log-driver=none"] {
            assert!(sc_args.contains(&flag.to_owned()), "missing hardening flag {flag}");
        }
    }
}

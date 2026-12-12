//! containerd's gRPC API and the Kubernetes CRI, served by the daemon on
//! Kiri's own engine (DESIGN.md). No containerd, runc or shim runs.
//!
//! One socket carries both, as containerd's does:
//!
//! - macOS: `~/.kiri/run/cri.sock` (`~/.kiri-dev/…` for Kiri Dev),
//!   0600 in a 0700 directory;
//! - Linux: beside docker.sock, `/run/kiri/cri.sock` as packaged,
//!   0660 to the socket group (`KIRI_SOCKET_GROUP`) with the same access
//!   list as docker.sock;
//! - Windows: kiri-win serves `\\.\pipe\kiri-cri` and relays it, by
//!   a `kiri bridge` of its own, to this socket in WSL.
//!
//! `KIRI_CRI_SOCKET` moves it; there is no second name. The default paths
//! of a real containerd (`/run/containerd/containerd.sock`) are never
//! touched.
//!
//! The server runs on one thread, `kiri-grpc`, with a current-thread tokio
//! runtime; the Docker API's threads are unchanged. Handlers that would
//! block (the engine, the VM, files) go through `spawn_blocking`. Peers are
//! checked on accept (`peer.rs`); every request then carries its `Peer`
//! in its extensions, and its `containerd-namespace` header, validated.
//!
//! Served: Version, Introspection, Namespaces, Events, Leases, Content,
//! Images, Snapshots, Diff, Transfer, Containers and Tasks (phases 1 to
//! 4), and the CRI's RuntimeService and ImageService (`super::cri`, phase
//! 5). What is not answers `Unimplemented`.

pub mod containers;
mod content;
mod diff;
pub mod layerfs;
mod events;
mod h2auth;
mod health;
pub mod images;
mod introspection;
mod leases;
pub mod moby;
mod namespaces;
pub mod snapshots;
pub mod streaming;
pub mod tasks;
pub mod taskio;
pub mod transfer;
pub mod version;

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tonic::{Request, Status};

use super::engine::Engine;
use super::meta::{self, Meta};
use super::peer::{self, Peer};
use crate::diag;

/// containerd's gRPC message limit (`defaults.DefaultMaxRecvMsgSize`), both
/// ways. tonic's own defaults differ (4 MiB in, unlimited out).
pub const MAX_MESSAGE: usize = 16 << 20;
/// HTTP/2 streams per connection, the header list, connections.
const MAX_STREAMS: u32 = 1024;
const MAX_HEADER_LIST: u32 = 16 << 10;
const MAX_CONNECTIONS: usize = 2048;
/// critest opens two connections per spec and never closes them (its
/// framework makes new clients in each BeforeEach): 128 ran out part way.
const MAX_CONNECTIONS_PER_UID: usize = 1024;
/// Blocking handlers at once.
const BLOCKING_THREADS: usize = 64;

/// The gRPC metadata key that names a request's namespace.
pub const NAMESPACE_HEADER: &str = "containerd-namespace";
/// The one that names the lease what a request creates is added to.
pub const LEASE_HEADER: &str = "containerd-lease";

/// What the services share.
#[derive(Debug)]
pub struct Ctx {
    pub engine: Arc<Engine>,
    pub meta: Arc<Meta>,
    /// Introspection.Server's UUID, kept in the data dir.
    pub uuid: String,
    pub cri: super::cri::State,
    /// Streams clients opened (`Streaming.Stream`) for Transfer to use.
    pub streams: streaming::Registry,
    /// Registered container cgroups for Linux engine-peer classification.
    #[allow(dead_code)]
    pub cgroups: Cgroups,
    /// Per-pod keepers and `/run/kiri-keeper/daemon.lock` on Linux nodes (Piece 3k-4).
    #[allow(dead_code)]
    pub keepers: Arc<super::keepers::Keepers>,
}

/// Registered container cgroup v2 paths (`container_id -> normalized path`
/// relative to `/sys/fs/cgroup`) used to classify engine peers without relying
/// on a fixed `…/kiri/<id>` prefix.
#[derive(Debug, Default)]
pub struct Cgroups {
    paths: Mutex<HashMap<String, String>>,
}

impl Cgroups {
    /// Registers a container's cgroup v2 path (relative to `/sys/fs/cgroup` or
    /// prefixed with `/sys/fs/cgroup`). Returns `false` if `id` is empty or
    /// `cgroup` is not a valid non-root cgroup path.
    #[allow(dead_code)]
    pub fn register(&self, id: &str, cgroup: &str) -> bool {
        if id.is_empty() {
            return false;
        }
        let Some(norm) = normalize_cgroup(cgroup) else {
            return false;
        };
        self.paths.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_owned(), norm);
        true
    }

    /// Removes any registered cgroup for `id`.
    #[allow(dead_code)]
    pub fn unregister(&self, id: &str) {
        self.paths.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn contains(&self, id: &str) -> bool {
        self.paths.lock().unwrap_or_else(|e| e.into_inner()).contains_key(id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn snapshot(&self) -> Vec<(String, String)> {
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// The variable that moves the socket.
const SOCKET_ENV: &str = "KIRI_CRI_SOCKET";
/// The socket's name, beside docker.sock.
const SOCKET_NAME: &str = "cri.sock";

/// Where the socket is: `KIRI_CRI_SOCKET`, else beside docker.sock.
pub fn socket_path() -> io::Result<PathBuf> {
    socket_path_for(std::env::var_os(SOCKET_ENV).as_deref(), super::socket_path)
}

fn socket_path_for(override_path: Option<&std::ffi::OsStr>, docker: impl FnOnce() -> io::Result<PathBuf>) -> io::Result<PathBuf> {
    match override_path {
        Some(s) => Ok(PathBuf::from(s)),
        None => Ok(docker()?.with_file_name(SOCKET_NAME)),
    }
}

/// Binds the socket and serves it on a thread of its own.
pub fn start(engine: Arc<Engine>) -> io::Result<PathBuf> {
    let path = socket_path()?;
    let listener = bind(&path)?;
    let _ = LISTENING.set(());
    #[cfg(target_os = "linux")]
    let eager = crate::node::node_mode() || has_persisted_state(engine.store.root(), &engine.meta);
    #[cfg(not(target_os = "linux"))]
    let eager = has_persisted_state(engine.store.root(), &engine.meta);
    let eager_ctx = if eager { Some(init_ctx(engine.clone())?) } else { None };
    let rule = peer::Rule::for_daemon();
    // Defer building the tokio runtime, tonic router, and (when no prior
    // containerd/CRI state exists outside node mode) CRI/task state until the
    // first client connects on cri.sock or an engine client arrives via vsock,
    // so daemons serving only the Docker API do not fault gRPC/CRI pages into RSS.
    let wake_r = match make_wake_pipe() {
        Ok((r, w)) => {
            let _ = GRPC_WAKE.set(w);
            Some(r)
        }
        Err(_) => None,
    };
    std::thread::Builder::new().name("kiri-grpc".into()).spawn(move || {
        wait_for_first_client(listener.as_raw_fd(), wake_r);
        let ctx = match eager_ctx {
            Some(ctx) => ctx,
            None => match init_ctx(engine) {
                Ok(ctx) => ctx,
                Err(e) => {
                    diag::error!("containerd API off: init failed", error = e);
                    notify_grpc_ready();
                    return;
                }
            },
        };
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(BLOCKING_THREADS).thread_name("kiri-grpc-blocking").build() {
            Ok(rt) => rt,
            Err(e) => {
                diag::error!("containerd API off: no runtime", error = e);
                notify_grpc_ready();
                return;
            }
        };
        let _ = RUNTIME.set(rt.handle().clone());
        if let Err(e) = rt.block_on(serve(listener, rule, ctx)) {
            diag::error!("containerd API stopped", error = e);
        }
        notify_grpc_ready();
    })?;
    Ok(path)
}

fn has_persisted_state(root: &Path, meta: &Meta) -> bool {
    if !meta.spaces().is_empty() {
        return true;
    }
    let ctrd = root.join("containerd");
    ctrd.join("cri.json").exists() || ctrd.join("views").exists()
}

#[cold]
#[inline(never)]
fn init_ctx(engine: Arc<Engine>) -> io::Result<Arc<Ctx>> {
    let meta = engine.meta.clone();
    let uuid = server_uuid(engine.store.root())?;
    let cri = super::cri::State::open(engine.store.root());
    let keepers = Arc::new(super::keepers::Keepers::default());
    #[cfg(target_os = "linux")]
    if crate::node::node_mode()
        && let Err(e) = keepers.ensure_daemon_lock()
    {
        diag::warn!("acquiring node keeper daemon.lock", error = e);
    }
    let ctx = Arc::new(Ctx { engine, meta, uuid, cri, streams: streaming::Registry::default(), cgroups: Cgroups::default(), keepers });
    tasks::install(&ctx);
    super::cri::install(&ctx);
    // Views of snapshots that are gone (a crash, an older run).
    snapshots::sweep_views(&ctx);
    let _ = CTX.set(ctx.clone());
    Ok(ctx)
}

static LISTENING: OnceLock<()> = OnceLock::new();

static GRPC_WAKE: OnceLock<OwnedFd> = OnceLock::new();
static GRPC_READY: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

fn make_wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: valid 2-int array for pipe(2).
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in fds {
        // SAFETY: setting FD_CLOEXEC and O_NONBLOCK on freshly created pipe fds.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl >= 0 {
                libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
    }
    // SAFETY: fresh owned descriptors returned by pipe(2).
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn wait_for_first_client(listener_fd: std::os::fd::RawFd, wake_r: Option<OwnedFd>) {
    let mut pfds = [
        libc::pollfd { fd: listener_fd, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: wake_r.as_ref().map_or(-1, AsRawFd::as_raw_fd), events: libc::POLLIN, revents: 0 },
    ];
    let nfds: libc::nfds_t = if wake_r.is_some() { 2 } else { 1 };
    loop {
        // SAFETY: valid pollfd array of length `nfds`.
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, -1) };
        if r > 0 || (r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted) {
            return;
        }
    }
}

fn notify_grpc_ready() {
    let (lock, cv) = &GRPC_READY;
    let mut ready = lock.lock().unwrap_or_else(|e| e.into_inner());
    *ready = true;
    cv.notify_all();
}

fn ensure_grpc_started() {
    if INCOMING.get().is_some() && RUNTIME.get().is_some() {
        return;
    }
    if let Some(w) = GRPC_WAKE.get() {
        let b = [1u8];
        // SAFETY: non-blocking 1-byte write to wake pipe.
        unsafe { libc::write(w.as_raw_fd(), b.as_ptr().cast(), 1) };
    }
    let (lock, cv) = &GRPC_READY;
    let mut ready = lock.lock().unwrap_or_else(|e| e.into_inner());
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !*ready && (INCOMING.get().is_none() || RUNTIME.get().is_none()) {
        let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else { break };
        let res = cv.wait_timeout(ready, left).unwrap_or_else(|e| e.into_inner());
        ready = res.0;
    }
}

fn bind(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        // macOS: the run dir is the user's alone (docker.sock is in it too).
        // SAFETY: geteuid has no preconditions.
        #[cfg(target_os = "macos")]
        if std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir)?) == unsafe { libc::geteuid() } {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    // The daemon has checked docker.sock already: no other Kiri serves this
    // run dir, so a socket left here is a dead daemon's.
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    // In Kubernetes node mode, cri.sock stays strictly 0600 root with no group
    // access (design.md Q4 / Piece 3f-2).
    #[cfg(target_os = "linux")]
    let skip_group = crate::node::node_mode();
    #[cfg(not(target_os = "linux"))]
    let skip_group = false;
    if !skip_group
        && let Some(group) = std::env::var_os("KIRI_SOCKET_GROUP")
    {
        super::socket_group(path, &group)?;
        #[cfg(target_os = "linux")]
        if let Err(e) = super::access::grant(path, &group.to_string_lossy()) {
            diag::warn!("containerd socket access list not written: new members sign in again first", error = e);
        }
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Introspection.Server's UUID: made once, kept in `<data>/containerd/uuid`.
fn server_uuid(data: &Path) -> io::Result<String> {
    let file = data.join("containerd").join("uuid");
    if let Ok(s) = std::fs::read_to_string(&file) {
        let s = s.trim();
        if s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Ok(s.to_owned());
        }
    }
    let mut b = [0u8; 16];
    io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let uuid = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&file, &uuid)?;
    Ok(uuid)
}

#[cold]
#[inline(never)]
async fn serve(listener: std::os::unix::net::UnixListener, rule: peer::Rule, ctx: Arc<Ctx>) -> Result<(), tonic::transport::Error> {
    use kiri_api_proto::containerd::services as c;
    use kiri_api_proto::runtime::v1 as cri;
    let listener = tokio::net::UnixListener::from_std(listener).map_err(|e| {
        diag::error!("containerd socket", error = e);
        e
    });
    let Ok(listener) = listener else { return Ok(()) };
    let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Conn>>(16);
    let slots = SLOTS.get_or_init(|| Arc::new(Slots::default())).clone();
    let _ = INCOMING.set(tx.clone());
    notify_grpc_ready();
    tokio::spawn(accept(listener, rule, slots, tx));

    macro_rules! svc {
        ($server:path, $imp:expr) => {
            tonic::service::interceptor::InterceptedService::new(<$server>::new($imp).max_decoding_message_size(MAX_MESSAGE).max_encoding_message_size(MAX_MESSAGE), check_namespace)
        };
    }
    tonic::transport::Server::builder()
        .max_concurrent_streams(MAX_STREAMS)
        .http2_max_header_list_size(MAX_HEADER_LIST)
        .http2_keepalive_interval(Some(Duration::from_secs(2 * 3600)))
        .http2_keepalive_timeout(Some(Duration::from_secs(20)))
        .add_service(svc!(c::version::v1::version_server::VersionServer<version::Service>, version::Service))
        .add_service(svc!(kiri_api_proto::grpc::health::v1::health_server::HealthServer<health::Service>, health::Service))
        .add_service(svc!(c::introspection::v1::introspection_server::IntrospectionServer<introspection::Service>, introspection::Service(ctx.clone())))
        .add_service(svc!(c::namespaces::v1::namespaces_server::NamespacesServer<namespaces::Service>, namespaces::Service(ctx.clone())))
        .add_service(svc!(c::events::v1::events_server::EventsServer<events::Service>, events::Service(ctx.clone())))
        .add_service(svc!(c::content::v1::content_server::ContentServer<content::Service>, content::Service(ctx.clone())))
        .add_service(svc!(c::images::v1::images_server::ImagesServer<images::Service>, images::Service(ctx.clone())))
        .add_service(svc!(c::leases::v1::leases_server::LeasesServer<leases::Service>, leases::Service(ctx.clone())))
        .add_service(svc!(c::streaming::v1::streaming_server::StreamingServer<streaming::Service>, streaming::Service(ctx.clone())))
        .add_service(svc!(c::transfer::v1::transfer_server::TransferServer<transfer::Service>, transfer::Service(ctx.clone())))
        .add_service(svc!(c::snapshots::v1::snapshots_server::SnapshotsServer<snapshots::Service>, snapshots::Service(ctx.clone())))
        .add_service(svc!(c::diff::v1::diff_server::DiffServer<diff::Service>, diff::Service(ctx.clone())))
        .add_service(svc!(c::containers::v1::containers_server::ContainersServer<containers::Service>, containers::Service(ctx.clone())))
        .add_service(svc!(c::tasks::v1::tasks_server::TasksServer<tasks::Service>, tasks::Service(ctx.clone())))
        .add_service(svc!(cri::runtime_service_server::RuntimeServiceServer<super::cri::Runtime>, super::cri::Runtime(ctx.clone())))
        .add_service(svc!(cri::image_service_server::ImageServiceServer<super::cri::Images>, super::cri::Images(ctx.clone())))
        .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
}

/// Accepts clients, checks who they are and hands them to the server.
async fn accept(listener: tokio::net::UnixListener, rule: peer::Rule, slots: Arc<Slots>, tx: tokio::sync::mpsc::Sender<io::Result<Conn>>) {
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                // Out of descriptors, most likely: wait rather than spin.
                diag::warn!("containerd socket: accept failed", error = e);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let peer = match peer::of(stream.as_fd()) {
            // A Linux host's containers mount this socket itself: one of
            // the engine's own is an engine peer, its paths in its root.
            Ok(p) => match engine_peer(p) {
                Ok(p) => p,
                Err(why) => {
                    diag::warn!("containerd socket: client refused", why = why);
                    continue;
                }
            },
            Err(e) => {
                diag::warn!("containerd socket: a client without credentials refused", error = e);
                continue;
            }
        };
        if let Err(why) = rule.admit(&peer) {
            diag::warn!("containerd socket: client refused", why = why, pid = peer.pid.unwrap_or(0));
            continue;
        }
        let Some(slot) = slots.take(peer.uid) else {
            diag::warn!("containerd socket: too many connections; client refused", uid = peer.uid);
            continue;
        };
        if tx.send(Ok(Conn { stream: h2auth::H2AuthStream::new(stream), peer, _slot: slot })).await.is_err() {
            return;
        }
    }
}

/// The services' shared state, the server's runtime and its queue of
/// connections, for the debug counts and the in-engine relay.
static CTX: std::sync::OnceLock<Arc<Ctx>> = std::sync::OnceLock::new();

/// The service's context, once it serves.
pub fn context() -> Option<Arc<Ctx>> {
    CTX.get().cloned()
}
static RUNTIME: std::sync::OnceLock<tokio::runtime::Handle> = std::sync::OnceLock::new();
static INCOMING: std::sync::OnceLock<tokio::sync::mpsc::Sender<io::Result<Conn>>> = std::sync::OnceLock::new();
static SLOTS: std::sync::OnceLock<Arc<Slots>> = std::sync::OnceLock::new();

/// The connection slot bucket engine peers share (they have no host uid).
const ENGINE_PEERS_UID: u32 = u32::MAX - 1;

/// On a Linux host: a client whose process is in one of the engine's live
/// registered container cgroups (equal or below) is that container's engine
/// peer, so its FIFOs and logs are opened in that container's root.
///
/// Fails closed: a client whose cgroup cannot be read (it exited after
/// `connect()`, leaving the socket to a child) could be in a container,
/// so it is refused rather than taken as a host peer (review 1 L3).
fn engine_peer(p: Peer) -> Result<Peer, &'static str> {
    #[cfg(target_os = "linux")]
    if let Some(pid) = p.pid.filter(|p| *p > 0) {
        let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
        let live = match (cg.as_deref(), CTX.get()) {
            (Some(text), Some(ctx)) => live_cgroups_for(
                &ctx.cgroups,
                text,
                &containers_cgroup(),
                |id| ctx.engine.with_id(id, |c| c.status == super::engine::Status::Running).unwrap_or(false),
            ),
            _ => Vec::new(),
        };
        return classify(p, pid, cg.as_deref(), live.iter().map(|(id, c)| (id.as_str(), c.as_str())));
    }
    Ok(p)
}

/// Normalizes a cgroup v2 path relative to `/sys/fs/cgroup` (leading `/`, no
/// trailing `/`). Rejects root (`/`), relative paths, `..`/`.`/empty segments,
/// and control characters.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn normalize_cgroup(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let rel = match raw.strip_prefix("/sys/fs/cgroup") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest,
        _ => raw,
    };
    let rel = rel.trim_end_matches('/');
    if !rel.starts_with('/') || rel.len() <= 1 {
        return None;
    }
    if rel[1..].split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return None;
    }
    Some(rel.to_owned())
}

/// The unified cgroup v2 path (`0::...`) from a `/proc/<pid>/cgroup` snapshot.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cgroup2_path(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|l| l.strip_prefix("0::")).and_then(|p| {
        let p = p.trim_end();
        if !p.starts_with('/') {
            return None;
        }
        let trimmed = p.trim_end_matches('/');
        Some(if trimmed.is_empty() { "/" } else { trimmed })
    })
}

/// Collects the live `(container_id, cgroup)` pairs relevant to `peer_cgroup`:
/// every explicitly registered live container cgroup, plus the default
/// `<default_prefix>/<id>` cgroup for a live container that has not registered
/// a custom cgroup elsewhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn live_cgroups_for(
    cgroups: &Cgroups,
    peer_cgroup: &str,
    default_prefix: &str,
    mut is_running: impl FnMut(&str) -> bool,
) -> Vec<(String, String)> {
    let mut live: Vec<(String, String)> = cgroups
        .snapshot()
        .into_iter()
        .filter(|(id, _)| is_running(id))
        .collect();
    if let (Some(peer_path), Some(prefix)) = (cgroup2_path(peer_cgroup), normalize_cgroup(default_prefix))
        && let Some(id) = peer_path.strip_prefix(&prefix).and_then(|r| r.strip_prefix('/')).and_then(|r| r.split('/').next())
        && id.len() == 64
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && !cgroups.contains(id)
        && is_running(id)
    {
        live.push((id.to_owned(), format!("{prefix}/{id}")));
    }
    live
}

/// `engine_peer` given `/proc/<pid>/cgroup` (None: unreadable) and the set of
/// live registered `(container_id, cgroup)` entries.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn classify<'a>(
    p: Peer,
    pid: i32,
    cgroup: Option<&str>,
    registered: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Peer, &'static str> {
    let Some(cg) = cgroup else { return Err("the client's cgroup cannot be read") };
    match container_of_registered(cg, registered) {
        Some(id) => Ok(Peer { kind: peer::Kind::Engine { container: id, pid: pid as u32 }, ..p }),
        None => Ok(p),
    }
}

/// The cgroup the agent puts containers under, as `/proc/<pid>/cgroup`
/// shows it: what the agent recorded (`/var/lib/kiri/agent.cgroup`), else
/// `/kiri`.
#[cfg(target_os = "linux")]
fn containers_cgroup() -> String {
    std::fs::read_to_string("/var/lib/kiri/agent.cgroup")
        .ok()
        .and_then(|p| normalize_cgroup(p.trim()))
        .unwrap_or_else(|| "/kiri".to_owned())
}

/// The registered Kiri container whose cgroup `cgroup` is equal to or below.
/// When registered cgroups nest, the deepest match wins.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn container_of_registered<'a>(
    cgroup: &str,
    registered: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<String> {
    let peer_path = cgroup2_path(cgroup)?;
    registered
        .into_iter()
        .filter_map(|(id, raw_cg)| {
            let cg = normalize_cgroup(raw_cg)?;
            let matched = peer_path == cg || peer_path.strip_prefix(&cg).is_some_and(|rest| rest.starts_with('/'));
            matched.then_some((cg.len(), id))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, id)| id.to_owned())
}

/// A client inside the engine, relayed by the guest agent (the VM's
/// containerd socket, crates/kiri-init/src/linux/peerio.rs): its first
/// line, written by the agent, names its container, pid, uid and gid.
/// The rest of the stream is gRPC, served like any other connection.
pub fn adopt_engine_client(stream: kiri_vmm::VsockStream) {
    let _ = std::thread::Builder::new().name("kiri-ctrd-engine".into()).spawn(move || {
        let Ok(mut from_guest) = stream.fd.try_clone().map(std::fs::File::from) else { return };
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while line.len() < 256 {
            match io::Read::read(&mut from_guest, &mut b) {
                Ok(1) if b[0] == b'\n' => break,
                Ok(1) => line.push(b[0]),
                _ => return,
            }
        }
        let text = String::from_utf8_lossy(&line).into_owned();
        let f: Vec<&str> = text.split(' ').collect();
        let (Some(id), Some(pid), Some(uid), Some(gid)) = (f.first(), f.get(1).and_then(|v| v.parse::<u32>().ok()), f.get(2).and_then(|v| v.parse().ok()), f.get(3).and_then(|v| v.parse().ok()))
        else {
            return;
        };
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return;
        }
        let peer = Peer { uid, gid, pid: Some(pid as i32), kind: peer::Kind::Engine { container: (*id).to_owned(), pid } };
        ensure_grpc_started();
        let (Some(tx), Some(slots), Some(rt)) = (INCOMING.get(), SLOTS.get(), RUNTIME.get()) else { return };
        let Some(slot) = slots.take(ENGINE_PEERS_UID) else {
            diag::warn!("containerd socket: too many connections from inside the engine; client refused");
            return;
        };
        let Ok((ours, theirs)) = std::os::unix::net::UnixStream::pair() else { return };
        // The server's end, then this thread relays the guest's bytes.
        let conn = {
            let _enter = rt.enter();
            if ours.set_nonblocking(true).is_err() {
                return;
            }
            match tokio::net::UnixStream::from_std(ours) {
                Ok(s) => Conn { stream: h2auth::H2AuthStream::new(s), peer, _slot: slot },
                Err(_) => return,
            }
        };
        if tx.blocking_send(Ok(conn)).is_err() {
            return;
        }
        let (Ok(mut up), Ok(to_guest)) = (theirs.try_clone(), stream.fd.try_clone()) else { return };
        let mut to_guest = std::fs::File::from(to_guest);
        let mut down = theirs;
        let back = std::thread::spawn(move || {
            let _ = io::copy(&mut down, &mut to_guest);
            // SAFETY: half-closing a socket we hold.
            unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&to_guest), libc::SHUT_WR) };
        });
        let _ = io::copy(&mut from_guest, &mut up);
        let _ = up.shutdown(std::net::Shutdown::Write);
        let _ = back.join();
        drop(stream);
    });
}

/// What `/kiri/debug/containerd` reports: the API's live objects, each of
/// which must go back to its idle value after a workload (TESTING.md 4.3).
pub fn debug() -> serde_json::Value {
    let Some(ctx) = CTX.get() else {
        if LISTENING.get().is_some() {
            return serde_json::json!({
                "serving": true,
                "connections": 0,
                "engine_connections": 0,
                "event_subscribers": 0,
                "ingests": 0,
                "transfer_streams": 0,
                "tasks": 0,
                "execs": 0,
                "io_streams": 0,
                "io_sets": 0,
                "io_dropped_bytes": 0,
                "tokio_alive_tasks": 0,
                "agent_rss_kib": 0,
                "cri": {"pods": 0, "containers": 0, "logs": 0, "event_subscribers": 0, "stream": {"port": 0, "sessions": 0, "tokens": 0}},
            });
        }
        return serde_json::json!({"serving": false});
    };
    let (conns, engine_conns) = SLOTS.get().map_or((0, 0), |s| {
        let u = s.used.lock().unwrap_or_else(|e| e.into_inner());
        (u.0, u.1.get(&ENGINE_PEERS_UID).copied().unwrap_or(0))
    });
    let (tasks, execs) = tasks::counts();
    let (streams, io_sets, dropped) = taskio::counts();
    serde_json::json!({
        "serving": true,
        "connections": conns,
        "engine_connections": engine_conns,
        "event_subscribers": ctx.engine.bus.subscribers(),
        "ingests": ctx.engine.ingests.count(),
        "transfer_streams": ctx.streams.count(),
        "tasks": tasks,
        "execs": execs,
        "io_streams": streams,
        "io_sets": io_sets,
        "io_dropped_bytes": dropped,
        "tokio_alive_tasks": RUNTIME.get().map_or(0, |h| h.metrics().num_alive_tasks()),
        "agent_rss_kib": ctx.engine.agent_rss().unwrap_or(0) / 1024,
        "cri": super::cri::counts(ctx),
    })
}

/// Stops every Kubernetes node pod through CRI (`StopPodSandbox`), cleans up
/// any orphaned live keepers, and stops non-CRI node-agent containers
/// (design.md K12 / Piece 3s-2). Called by `POST /kiri/keeper/stop` from
/// `kiri keeper stop`.
pub fn stop_all_node_pods() -> Result<serde_json::Value, crate::daemon::engine::Error> {
    let Some(ctx) = CTX.get() else {
        return Ok(serde_json::json!({"stopped_pods": 0, "errors": []}));
    };
    let pod_ids: Vec<String> = ctx.cri.store().lock().pods.keys().cloned().collect();
    let mut stopped_pods = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for pod_id in &pod_ids {
        match super::cri::pods::stop(ctx, pod_id) {
            Ok(()) => stopped_pods += 1,
            Err(e) => errors.push(format!("stop pod {pod_id}: {}", e.message())),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let known: std::collections::HashSet<&str> = pod_ids.iter().map(String::as_str).collect();
        for rec in crate::daemon::keepers::list_live_keepers(ctx.keepers.root()) {
            if !known.contains(rec.pod_id.as_str()) {
                if let Err(e) = ctx.keepers.stop_for_pod(&ctx.engine, &rec.pod_id) {
                    errors.push(format!("stop orphan keeper {}: {e}", rec.pod_id));
                } else {
                    stopped_pods += 1;
                }
            }
        }
        // Clear any remaining CNI cache entries (e.g. orphans without a pod record).
        if let Some(cni) = ctx.cri.cni() {
            for (pod_id, why) in super::cni::gc::del_all_cached(cni) {
                errors.push(format!("CNI DEL {pod_id}: {why}"));
            }
        }
        let _ = std::fs::remove_file(ctx.keepers.root().join("upgrade-pending"));
    }
    if !errors.is_empty() {
        return Err(crate::daemon::engine::Error::Io(std::io::Error::other(errors.join("; "))));
    }
    Ok(serde_json::json!({"stopped_pods": stopped_pods, "errors": []}))
}

/// Open connections, in all and per uid.
#[derive(Debug, Default)]
struct Slots {
    used: Mutex<(usize, HashMap<u32, usize>)>,
}

/// One connection's place; given back when the connection closes.
#[derive(Debug)]
struct Slot {
    slots: Arc<Slots>,
    uid: u32,
}

impl Slots {
    fn take(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        let mut u = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let mine = u.1.get(&uid).copied().unwrap_or(0);
        if u.0 >= MAX_CONNECTIONS || mine >= MAX_CONNECTIONS_PER_UID {
            return None;
        }
        u.0 += 1;
        u.1.insert(uid, mine + 1);
        Some(Slot { slots: self.clone(), uid })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut u = self.slots.used.lock().unwrap_or_else(|e| e.into_inner());
        u.0 -= 1;
        if let Some(n) = u.1.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                u.1.remove(&self.uid);
            }
        }
    }
}

/// An admitted connection: the stream, who is at the other end, and its slot.
#[derive(Debug)]
struct Conn {
    stream: h2auth::H2AuthStream<tokio::net::UnixStream>,
    peer: Peer,
    _slot: Slot,
}

impl tonic::transport::server::Connected for Conn {
    type ConnectInfo = Peer;
    fn connect_info(&self) -> Peer {
        self.peer.clone()
    }
}

impl AsyncRead for Conn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// A request's namespace, from its `containerd-namespace` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace(pub String);

/// A request's lease, from its `containerd-lease` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseId(pub String);

/// The lease a request names, if any.
pub fn lease<T>(req: &Request<T>) -> Option<String> {
    req.extensions().get::<LeaseId>().map(|l| l.0.clone())
}

/// Calls that may block for as long as a client or a container likes:
/// waits on a process, ExecSync, Transfer streams a client feeds. They get
/// threads of their own, at most this many, so they never hold the
/// `BLOCKING_THREADS` every other RPC and the kubelet's CRI calls need.
const LONG_THREADS: usize = 1024;
static LONG_RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Work that waits on others (see `LONG_THREADS`) on a thread of its own,
/// in the runtime's context. Past the cap it is refused, not queued.
pub async fn long_blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Status> {
    let raw = long_blocking_erased(Box::new(move || Box::new(f()) as Box<dyn std::any::Any + Send>)).await?;
    raw.downcast::<T>().map(|b| *b).map_err(|_| Status::internal("long_blocking task type mismatch"))
}

async fn long_blocking_erased(f: Box<dyn FnOnce() -> Box<dyn std::any::Any + Send> + Send>) -> Result<Box<dyn std::any::Any + Send>, Status> {
    use std::sync::atomic::Ordering;
    if LONG_RUNNING.fetch_add(1, Ordering::SeqCst) >= LONG_THREADS {
        LONG_RUNNING.fetch_sub(1, Ordering::SeqCst);
        return Err(Status::resource_exhausted(format!("too many waiting calls at once (at most {LONG_THREADS})")));
    }
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            LONG_RUNNING.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let handle = tokio::runtime::Handle::current();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new().name("kiri-grpc-wait".into()).spawn(move || {
        let _done = Done;
        let _rt = handle.enter();
        let _ = tx.send(f());
    });
    if let Err(e) = spawned {
        LONG_RUNNING.fetch_sub(1, Ordering::SeqCst);
        return Err(Status::resource_exhausted(format!("no thread for this call: {e}")));
    }
    rx.await.map_err(|_| Status::internal("the call ended without an answer"))
}

/// Work that blocks (files, the store, metadata writes) off the server thread.
/// Type-erased before `spawn_blocking` so tokio's blocking-task machinery is
/// monomorphized once instead of once per RPC handler.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Status> {
    let raw = blocking_erased(Box::new(move || Box::new(f()) as Box<dyn std::any::Any + Send>)).await?;
    raw.downcast::<T>().map(|b| *b).map_err(|_| Status::internal("blocking task type mismatch"))
}

async fn blocking_erased(f: Box<dyn FnOnce() -> Box<dyn std::any::Any + Send> + Send>) -> Result<Box<dyn std::any::Any + Send>, Status> {
    tokio::task::spawn_blocking(f).await.map_err(|e| Status::internal(e.to_string()))
}

/// Every request: a `containerd-namespace` header, if there is one, must
/// name a valid namespace; it is then in the request's extensions. A
/// request without one goes on: only services that are namespaced
/// (`required`) refuse it, as containerd does.
#[allow(clippy::result_large_err)]
fn check_namespace(mut req: Request<()>) -> Result<Request<()>, Status> {
    if let Some(v) = req.metadata().get(LEASE_HEADER) {
        let id = v.to_str().map_err(|_| Status::invalid_argument("lease: not valid text"))?.to_owned();
        meta::validate_lease_id(&id).map_err(status)?;
        req.extensions_mut().insert(LeaseId(id));
    }
    let ns = match req.metadata().get(NAMESPACE_HEADER) {
        None => return Ok(req),
        Some(v) => v.to_str().map_err(|_| Status::invalid_argument("namespace: not valid text"))?.to_owned(),
    };
    meta::validate_namespace(&ns).map_err(status)?;
    req.extensions_mut().insert(Namespace(ns));
    Ok(req)
}

/// The namespace a namespaced request names; containerd's
/// `NamespaceRequired`: FailedPrecondition when there is none.
#[allow(clippy::result_large_err)]
pub fn required<T>(req: &Request<T>) -> Result<String, Status> {
    req.extensions().get::<Namespace>().map(|n| n.0.clone()).ok_or_else(|| Status::failed_precondition("namespace is required: failed precondition"))
}

/// The gRPC status for a metadata error, with containerd's codes.
pub fn status(e: meta::Error) -> Status {
    match e {
        meta::Error::Invalid(m) => Status::invalid_argument(m),
        meta::Error::NotFound(m) => Status::not_found(m),
        meta::Error::Exists(m) => Status::already_exists(m),
        meta::Error::Precondition(m) => Status::failed_precondition(m),
        meta::Error::TooMany(m) => Status::resource_exhausted(m),
        meta::Error::Unavailable(m) => Status::unavailable(m),
        meta::Error::Io(m) => Status::internal(m),
    }
}

/// The guest's architecture as OCI names it.
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        a => a,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_header(v: &str) -> Request<()> {
        let mut r = Request::new(());
        r.metadata_mut().insert(NAMESPACE_HEADER, v.parse().unwrap());
        r
    }

    /// One socket for CRI and the containerd API, `cri.sock` beside
    /// docker.sock: `/run/kiri/cri.sock` for a root daemon on Linux,
    /// `~/.kiri/run/cri.sock` on the Mac and for a non-root one;
    /// `KIRI_CRI_SOCKET` moves it.
    #[test]
    fn the_socket_is_cri_sock_and_kiri_cri_socket_moves_it() {
        assert_eq!(SOCKET_ENV, "KIRI_CRI_SOCKET");
        let docker = |linux_root| move || super::super::socket_path_for(None, linux_root, Some("/home/me".as_ref()));
        assert_eq!(socket_path_for(None, docker(true)).unwrap(), Path::new("/run/kiri/cri.sock"));
        assert_eq!(socket_path_for(None, docker(false)).unwrap(), Path::new("/home/me/.kiri/run/cri.sock"));
        let over = Path::new("/srv/k/cri.sock");
        assert_eq!(socket_path_for(Some(over.as_os_str()), || Err(io::Error::other("not asked"))).unwrap(), over);
    }

    #[test]
    fn engine_peers_match_registered_cgroups_equal_or_below() {
        let id = "c".repeat(64);
        let other = "d".repeat(64);
        let pod_cg = format!("/kubepods/burstable/pod1/{id}");
        let scope_cg = format!("/kubepods.slice/kubepods-besteffort.slice/kiri-{id}.scope");
        let default_cg = format!("/system.slice/kiri.service/kiri/{id}");
        let reg = [(id.as_str(), pod_cg.as_str())];

        assert_eq!(container_of_registered(&format!("0::{pod_cg}\n"), reg), Some(id.clone()));
        assert_eq!(container_of_registered(&format!("0::{pod_cg}/sub/leaf\n"), reg), Some(id.clone()));
        assert_eq!(
            container_of_registered(&format!("12:memory:/kubepods/burstable/pod1/{other}\n0::{pod_cg}/child\n"), reg),
            Some(id.clone()),
            "only the unified cgroup v2 line is matched"
        );
        assert_eq!(container_of_registered(&format!("0::{scope_cg}\n"), [(id.as_str(), scope_cg.as_str())]), Some(id.clone()));
        assert_eq!(container_of_registered(&format!("0::{scope_cg}/app\n"), [(id.as_str(), scope_cg.as_str())]), Some(id.clone()));
        assert_eq!(
            container_of_registered(&format!("0::{default_cg}\n"), [(id.as_str(), format!("/sys/fs/cgroup{default_cg}").as_str())]),
            Some(id.clone())
        );

        for bad in [
            format!("0::/kubepods/burstable/pod1/{other}\n"),
            format!("0::/kiri/{other}\n"),
            format!("0::/kiri/{id}\n"),
            format!("0::{pod_cg}2\n"),
            format!("0::{pod_cg}-extra\n"),
            "0::/kubepods/burstable/pod1\n".to_owned(),
            format!("0::/user.slice/user-1000.slice{pod_cg}\n"),
            "0::/\n".to_owned(),
        ] {
            assert_eq!(container_of_registered(&bad, reg), None, "{bad}");
        }

        // Deepest match wins if registered cgroups ever nest.
        let inner_cg = format!("{pod_cg}/nested/{other}");
        assert_eq!(
            container_of_registered(&format!("0::{inner_cg}/leaf\n"), [(id.as_str(), pod_cg.as_str()), (other.as_str(), inner_cg.as_str())]),
            Some(other)
        );
    }

    #[test]
    fn a_peer_whose_cgroup_cannot_be_read_is_refused() {
        let id = "c".repeat(64);
        let other = "d".repeat(64);
        let cg = format!("/kiri/{id}");
        let reg = [(id.as_str(), cg.as_str())];
        let host = Peer { uid: 0, gid: 0, pid: Some(7), kind: peer::Kind::HostSameKernel };
        assert!(classify(host.clone(), 7, None, reg).is_err(), "an unreadable cgroup made a host peer");
        assert!(classify(host.clone(), 7, None, std::iter::empty()).is_err(), "an unreadable cgroup with empty registry must still fail closed");
        let p = classify(host.clone(), 7, Some(&format!("0::{cg}\n")), reg).unwrap();
        assert_eq!(p.kind, peer::Kind::Engine { container: id.clone(), pid: 7 });
        assert_eq!(classify(host.clone(), 7, Some(&format!("0::/kiri/{other}\n")), reg).unwrap().kind, peer::Kind::HostSameKernel);
        assert_eq!(classify(host.clone(), 7, Some("0::/user.slice\n"), reg).unwrap().kind, peer::Kind::HostSameKernel);
        assert_eq!(classify(host, 7, Some("0::/\n"), reg).unwrap().kind, peer::Kind::HostSameKernel);
    }

    #[test]
    fn peer_in_registered_pod_cgroup_is_an_engine_peer() {
        let id = "a".repeat(64);
        let unregistered = "b".repeat(64);
        let host = Peer { uid: 0, gid: 0, pid: Some(7), kind: peer::Kind::HostSameKernel };
        let cgroups = Cgroups::default();
        assert!(cgroups.register(&id, &format!("/sys/fs/cgroup/kubepods/burstable/pod1/{id}/")));

        // Equal and below the registered pod cgroup classify as Engine.
        for line in [format!("0::/kubepods/burstable/pod1/{id}\n"), format!("0::/kubepods/burstable/pod1/{id}/sub\n")] {
            let live = live_cgroups_for(&cgroups, &line, "/kiri", |x| x == id);
            let p = classify(host.clone(), 7, Some(&line), live.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap();
            assert_eq!(p.kind, peer::Kind::Engine { container: id.clone(), pid: 7 }, "{line}");
        }

        // An unregistered 64-hex cgroup (under kubepods or /kiri) stays a host peer.
        for line in [format!("0::/kubepods/burstable/pod1/{unregistered}\n"), format!("0::/kiri/{unregistered}\n")] {
            let live = live_cgroups_for(&cgroups, &line, "/kiri", |x| x == id);
            let p = classify(host.clone(), 7, Some(&line), live.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap();
            assert_eq!(p.kind, peer::Kind::HostSameKernel, "{line}");
        }

        // Once moved to a registered cgroup, the old /kiri/<id> path no longer matches it.
        let old_line = format!("0::/kiri/{id}\n");
        let live = live_cgroups_for(&cgroups, &old_line, "/kiri", |x| x == id);
        assert_eq!(classify(host.clone(), 7, Some(&old_line), live.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap().kind, peer::Kind::HostSameKernel);

        // When no longer running, a registered cgroup no longer classifies as an engine peer.
        let pod_line = format!("0::/kubepods/burstable/pod1/{id}\n");
        let live = live_cgroups_for(&cgroups, &pod_line, "/kiri", |_| false);
        assert_eq!(classify(host.clone(), 7, Some(&pod_line), live.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap().kind, peer::Kind::HostSameKernel);

        // Unregistered default container under /kiri/<other> still works while running.
        let default_line = format!("0::/kiri/{unregistered}/child\n");
        let live = live_cgroups_for(&cgroups, &default_line, "/kiri", |x| x == unregistered);
        assert_eq!(
            classify(host.clone(), 7, Some(&default_line), live.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap().kind,
            peer::Kind::Engine { container: unregistered, pid: 7 }
        );

        // Unregister removes the custom mapping; invalid/root paths are refused.
        cgroups.unregister(&id);
        let live = live_cgroups_for(&cgroups, &pod_line, "/kiri", |x| x == id);
        assert_eq!(classify(host, 7, Some(&pod_line), live.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap().kind, peer::Kind::HostSameKernel);
        for bad in ["", "/", "/sys/fs/cgroup", "/sys/fs/cgroup/", "kubepods/a", "/kubepods/../etc", "/kubepods/./a", "/kubepods//a", "/kubepods/a\n"] {
            assert!(!cgroups.register(&id, bad), "must reject {bad:?}");
        }
        assert!(!cgroups.register("", "/kubepods/a"));
    }

    #[test]
    fn namespace_header() {
        let r = check_namespace(with_header("k8s.io")).unwrap();
        assert_eq!(required(&r).unwrap(), "k8s.io");
        let r = check_namespace(Request::new(())).unwrap();
        assert_eq!(required(&r).unwrap_err().code(), tonic::Code::FailedPrecondition);
        for bad in ["../../etc", "a/b", "..", "-x", "a b", &"n".repeat(77)] {
            assert_eq!(check_namespace(with_header(bad)).unwrap_err().code(), tonic::Code::InvalidArgument, "{bad}");
        }
    }

    #[test]
    fn slots_are_capped_and_given_back() {
        let s = Arc::new(Slots::default());
        let mine: Vec<Slot> = (0..MAX_CONNECTIONS_PER_UID).map(|_| s.take(501).unwrap()).collect();
        assert!(s.take(501).is_none(), "per uid");
        let other = s.take(502).unwrap();
        drop(mine);
        assert!(s.take(501).is_some());
        drop(other);
        assert_eq!(s.used.lock().unwrap().0, 0);
        let all: Vec<Slot> = (0..MAX_CONNECTIONS).map(|i| s.take(i as u32).unwrap()).collect();
        assert!(s.take(9999).is_none(), "in all");
        drop(all);
    }

    #[test]
    fn uuids_are_kept() {
        let dir = std::env::temp_dir().join(format!("kiri-uuid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = server_uuid(&dir).unwrap();
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "4");
        assert_eq!(server_uuid(&dir).unwrap(), a);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

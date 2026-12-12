//! Task IO (DESIGN.md 5): the daemon plays the shim's part between a
//! process in the engine and the stdio a containerd client asked for.
//!
//! A client names each stream by a string: nothing (no stream), a FIFO it
//! made (`/path` or `fifo:///path`), a log file (`file:///path`), or on
//! Windows a named pipe it serves (`\\.\pipe\…`). Each is opened where the
//! client lives (`peer.rs`): a macOS or Linux host client's by the daemon
//! on the host (on Linux with the client's file-system ids); an engine
//! client's by the guest agent inside that client's container root; a
//! Windows client's by kiri-win, which dials the pipe as the user.
//! `binary://` loggers are refused: they run programs on the runtime host.
//!
//! One thread per stream. Output from the engine is queued per stream
//! without ever blocking the VM's event loop (at most `QUEUE_BYTES`; past
//! that a client that does not read loses output rather than growing the
//! daemon) and written as the client reads it. The process's exit is
//! reported once its output is written (or the reader has stalled for
//! `DRAIN_STALL`), so a client never misses the tail. stdin goes through
//! `Engine::input`, which waits on the agent's credit: a process that does
//! not read never grows memory either. Every thread ends on its own at
//! the process's end, or when the task is deleted ([`ProcIo::cancel`]).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use kiri_proto::Stream;
use tonic::Status;

use crate::daemon::engine::Engine;
use crate::daemon::peer::{Kind, Peer};

/// Output held for one stream before it is dropped.
const QUEUE_BYTES: usize = 8 << 20;
/// After the exit, how long a stream may make no progress (a client that
/// stopped reading, or never opened its FIFO) before its output is dropped.
const DRAIN_STALL: Duration = Duration::from_secs(5);
/// How often a waiting stream looks at whether it was cancelled.
const TICK: Duration = Duration::from_millis(100);
/// Streams open at once, in all (DESIGN.md 9.5).
/// How long stdin still waits for input after CloseIO.
const CLOSE_GRACE: Duration = Duration::from_millis(200);
pub const MAX_STREAMS: usize = 16_384;

/// Threads running a stream now, for the leak checks.
static STREAMS: AtomicUsize = AtomicUsize::new(0);
/// Output dropped because a client did not read it.
static DROPPED: AtomicUsize = AtomicUsize::new(0);

/// Live process IO, by the engine's id for the process (a task's engine
/// id, or an exec's engine exec id): where its output goes.
fn live() -> &'static Mutex<HashMap<String, Arc<ProcIo>>> {
    static L: std::sync::OnceLock<Mutex<HashMap<String, Arc<ProcIo>>>> = std::sync::OnceLock::new();
    L.get_or_init(Default::default)
}

fn lock_live() -> std::sync::MutexGuard<'static, HashMap<String, Arc<ProcIo>>> {
    live().lock().unwrap_or_else(|e| e.into_inner())
}

/// (stream threads, process IO sets, bytes dropped), for `/kiri/debug/containerd`.
pub fn counts() -> (usize, usize, usize) {
    (STREAMS.load(Ordering::Relaxed), lock_live().len(), DROPPED.load(Ordering::Relaxed))
}

/// Where a process's output can go inside the daemon itself: the CRI's
/// container logs and attach streams, an exec's streaming connection,
/// ExecSync's capture.
pub trait Sink: Send + Sync {
    /// Takes output of `stream`. It runs on the stream's own thread and
    /// may wait, but should give up once `give_up` says so (the process
    /// has ended and the reader stalled, or the task went). An error: the
    /// reader is gone, and the rest of this stream is dropped.
    fn write(&self, stream: Stream, data: &[u8], give_up: &dyn Fn() -> bool) -> io::Result<()>;
    /// No more output comes on `stream`.
    fn end(&self, stream: Stream);
}

/// A sink, and which of the process's streams it takes.
#[derive(Clone)]
pub struct SinkRef(pub Arc<dyn Sink>, pub Stream);

impl PartialEq for SinkRef {
    fn eq(&self, o: &Self) -> bool {
        Arc::ptr_eq(&self.0, &o.0) && self.1 == o.1
    }
}

impl Eq for SinkRef {}

impl std::fmt::Debug for SinkRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sink({:?})", self.1)
    }
}

/// What one stdio string names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Fifo(String),
    Log(String),
    /// A Windows named pipe the client serves.
    Pipe(String),
    /// A sink in the daemon (never from a client's string).
    Sink(SinkRef),
}

/// Parses one stdio string. `None` for no stream.
#[allow(clippy::result_large_err)]
pub fn parse(s: &str) -> Result<Option<Target>, Status> {
    if s.is_empty() {
        return Ok(None);
    }
    if s.starts_with("binary://") || s.starts_with("binary-v2://") {
        return Err(Status::invalid_argument("binary:// log drivers run programs on the runtime host; Kiri does not run them"));
    }
    if s.contains('\0') {
        return Err(Status::invalid_argument("stdio path contains NUL"));
    }
    if let Some(p) = s.strip_prefix("file://") {
        if !p.starts_with('/') {
            return Err(Status::invalid_argument(format!("{s}: a file:// log needs an absolute path")));
        }
        return Ok(Some(Target::Log(p.to_owned())));
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with(r"\\.\pipe\") || lower.starts_with("//./pipe/") {
        return Ok(Some(Target::Pipe(s.replace('/', "\\"))));
    }
    let p = s.strip_prefix("fifo://").unwrap_or(s);
    if !p.starts_with('/') {
        return Err(Status::invalid_argument(format!("{s}: stdio must be an absolute FIFO path, file://, or empty")));
    }
    Ok(Some(Target::Fifo(p.to_owned())))
}

/// An opened stream: a FIFO or file, or a connection that carries one's
/// bytes (the guest's for an engine client, kiri-win's for a pipe).
pub struct Endpoint {
    file: File,
    /// Keeps a guest connection open as long as the stream.
    _vsock: Option<kiri_vmm::VsockStream>,
}

impl Endpoint {
    fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    /// Writes all of `data` (blocking).
    pub fn write_all(&self, data: &[u8]) -> io::Result<()> {
        io::Write::write_all(&mut &self.file, data)
    }
}

fn of_vsock(s: kiri_vmm::VsockStream) -> io::Result<Endpoint> {
    let file = File::from(s.fd.try_clone()?);
    Ok(Endpoint { file, _vsock: Some(s) })
}

/// Runs `f` with this thread's file-system ids set to the peer's: a Linux
/// daemon (root) then opens only what the client itself could. Elsewhere
/// the daemon is the client's own user already.
pub fn as_peer<T>(peer: &Peer, f: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid has no preconditions; setfsuid/setfsgid change
        // only this thread's file-system ids, and are put back below.
        let switch = unsafe { libc::geteuid() } == 0 && peer.uid != 0;
        // The daemon's supplementary groups would still apply to the
        // open: this thread takes the peer's gid as its only group. The
        // raw syscalls change this thread alone (glibc's setgroups changes
        // every thread).
        let mut saved = [0 as libc::gid_t; 256];
        let mut n: libc::c_long = -1;
        if switch {
            let one = [peer.gid];
            // SAFETY: getgroups/setgroups on this thread, with buffers of the sizes given.
            unsafe {
                n = libc::syscall(libc::SYS_getgroups, saved.len() as libc::c_long, saved.as_mut_ptr());
                if n >= 0 {
                    libc::syscall(libc::SYS_setgroups, 1 as libc::c_long, one.as_ptr());
                }
                libc::setfsgid(peer.gid);
                libc::setfsuid(peer.uid);
            }
        }
        let r = f();
        if switch {
            // SAFETY: as above; the saved groups go back.
            unsafe {
                libc::setfsuid(0);
                libc::setfsgid(0);
                if n >= 0 {
                    libc::syscall(libc::SYS_setgroups, n, saved.as_ptr());
                }
            }
        }
        r
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = peer;
        f()
    }
}

fn open_flags(path: &str, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    let c = std::ffi::CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: a valid path; the descriptor is owned at once.
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) })
}

fn must_be(f: &File, fifo: bool) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let t = f.metadata()?.file_type();
    if fifo && !t.is_fifo() {
        return Err(io::Error::other("not a FIFO"));
    }
    if !fifo && !t.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(())
}

fn set_nonblocking(fd: RawFd) {
    // SAFETY: fcntl on a descriptor we hold.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
}

/// Waits, before the last writer closes a FIFO, until its last write is
/// some milliseconds old. On macOS a reader blocked in read(2) now and then
/// misses the EOF of a close that comes right behind a write (about once
/// in 20,000 in a plain Python loop, no Kiri involved), and the
/// client then waits for EOF for good; with the write a moment old it was
/// not seen in 60,000.
fn settle_before_close(last_write: Option<Instant>) {
    const SETTLE: Duration = Duration::from_millis(5);
    if cfg!(target_os = "macos")
        && let Some(left) = last_write.and_then(|t| SETTLE.checked_sub(t.elapsed()))
    {
        std::thread::sleep(left);
    }
}

fn wait_fd(fd: RawFd, events: i16, timeout: Duration) {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: one pollfd that lives through the call.
    unsafe { libc::poll(&mut p, 1, timeout.as_millis() as i32) };
}

/// Where a client's stdio is opened.
#[derive(Clone)]
pub struct Opener {
    pub peer: Peer,
    pub engine: Arc<Engine>,
}

impl Opener {
    /// Opens a log file now: it never blocks, and a bad path fails the
    /// request.
    pub fn log(&self, path: &str) -> Result<Endpoint, Status> {
        let fail = |e: String| Status::invalid_argument(format!("file://{path}: {e}"));
        match &self.peer.kind {
            Kind::Engine { container, pid } => {
                let s = self.engine.peer_open(container, *pid, path, kiri_proto::peer_open::LOG).map_err(|e| fail(why(e)))?;
                of_vsock(s).map_err(|e| fail(e.to_string()))
            }
            _ => {
                if windows_peer(&self.peer) {
                    return Err(fail("file:// logs from Windows are not supported yet; use --null-io or pipes".into()));
                }
                let f = as_peer(&self.peer, || open_flags(path, libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_NONBLOCK, 0o640)).map_err(|e| fail(e.to_string()))?;
                must_be(&f, false).map_err(|e| fail(e.to_string()))?;
                // Clear O_NONBLOCK now that we confirmed `f` is a regular file.
                // SAFETY: fcntl on a descriptor we own.
                unsafe {
                    let fl = libc::fcntl(f.as_raw_fd(), libc::F_GETFL);
                    if fl >= 0 {
                        libc::fcntl(f.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK);
                    }
                }
                Ok(Endpoint { file: f, _vsock: None })
            }
        }
    }

    /// Opens a target the engine's output goes to. Host FIFOs wait (in the
    /// stream's thread) for the client to open its end, as a shim's open
    /// does; the others are open at once.
    fn out(&self, t: &Target, cancel: &AtomicBool, stalled: impl Fn() -> bool) -> io::Result<Option<Endpoint>> {
        match (t, &self.peer.kind) {
            (Target::Log(_), _) | (Target::Sink(_), _) => unreachable!("opened at create"),
            (Target::Fifo(p), Kind::Engine { container, pid }) => {
                let s = self.engine.peer_open(container, *pid, p, kiri_proto::peer_open::WRITE).map_err(|e| io::Error::other(why(e)))?;
                of_vsock(s).map(Some)
            }
            (Target::Pipe(name), _) => super::super::pipedial::dial(name).map(|f| Some(Endpoint { file: f, _vsock: None })),
            (Target::Fifo(p), _) => loop {
                // Write-only and non-blocking: ENXIO until the client opens
                // its reading end.
                match as_peer(&self.peer, || open_flags(p, libc::O_WRONLY | libc::O_NONBLOCK, 0)) {
                    Ok(f) => {
                        must_be(&f, true)?;
                        return Ok(Some(Endpoint { file: f, _vsock: None }));
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                        if cancel.load(Ordering::SeqCst) || stalled() {
                            return Ok(None);
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => return Err(e),
                }
            },
        }
    }

    /// Opens the client's stdin. A host FIFO waits for the client's writer,
    /// in the stream's thread ([`ProcIo::cancel`] wakes it).
    fn input(&self, t: &Target) -> io::Result<Endpoint> {
        match (t, &self.peer.kind) {
            (Target::Log(_), _) => Err(io::Error::other("stdin cannot be a file:// log")),
            (Target::Sink(_), _) => Err(io::Error::other("stdin cannot be a sink")),
            (Target::Fifo(p), Kind::Engine { container, pid }) => {
                let s = self.engine.peer_open(container, *pid, p, kiri_proto::peer_open::READ).map_err(|e| io::Error::other(why(e)))?;
                of_vsock(s)
            }
            (Target::Pipe(name), _) => super::super::pipedial::dial(name).map(|f| Endpoint { file: f, _vsock: None }),
            (Target::Fifo(p), _) => {
                let f = as_peer(&self.peer, || open_flags(p, libc::O_RDONLY, 0))?;
                must_be(&f, true)?;
                Ok(Endpoint { file: f, _vsock: None })
            }
        }
    }

    /// Wakes a host stdin FIFO open that waits for a writer: one appears
    /// for a moment.
    fn unblock_input(&self, t: &Target) {
        if let (Target::Fifo(p), Kind::HostOtherKernel | Kind::HostSameKernel) = (t, &self.peer.kind) {
            if windows_peer(&self.peer) {
                return;
            }
            let _ = as_peer(&self.peer, || open_flags(p, libc::O_WRONLY | libc::O_NONBLOCK, 0));
        }
    }
}

/// A Windows client (through kiri-win, to a daemon in WSL).
fn windows_peer(peer: &Peer) -> bool {
    #[cfg(target_os = "linux")]
    {
        peer.kind == Kind::HostOtherKernel && crate::daemon::binds::wsl().is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = peer;
        false
    }
}

/// Checks a set of stdio strings against the peer before anything starts.
#[allow(clippy::result_large_err)]
pub fn check(peer: &Peer, stdin: &str, stdout: &str, stderr: &str) -> Result<[Option<Target>; 3], Status> {
    let t = [parse(stdin)?, parse(stdout)?, parse(stderr)?];
    for x in t.iter().flatten() {
        match x {
            Target::Pipe(_) if !windows_peer(peer) => return Err(Status::invalid_argument("named pipes are for Windows clients")),
            Target::Fifo(_) if windows_peer(peer) => return Err(Status::invalid_argument("a Windows client's stdio must be named pipes (\\\\.\\pipe\\…)")),
            _ => {}
        }
    }
    if matches!(t[0], Some(Target::Log(_))) {
        return Err(Status::invalid_argument("stdin cannot be a file:// log"));
    }
    Ok(t)
}

/// Output queued for one stream.
#[derive(Default)]
struct Queue {
    st: Mutex<QState>,
    cv: Condvar,
}

#[derive(Default)]
struct QState {
    chunks: VecDeque<Vec<u8>>,
    bytes: usize,
    /// The process has ended: no more output comes.
    end: bool,
    /// When the process ended.
    ended_at: Option<Instant>,
}

impl Queue {
    fn lock(&self) -> std::sync::MutexGuard<'_, QState> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push(&self, data: &[u8]) {
        let mut q = self.lock();
        if q.end {
            return;
        }
        if q.bytes + data.len() > QUEUE_BYTES {
            DROPPED.fetch_add(data.len(), Ordering::Relaxed);
            return;
        }
        q.bytes += data.len();
        q.chunks.push_back(data.to_vec());
        drop(q);
        self.cv.notify_all();
    }

    fn end(&self) {
        let mut q = self.lock();
        q.end = true;
        q.ended_at.get_or_insert_with(Instant::now);
        drop(q);
        self.cv.notify_all();
    }
}

/// When every output stream of a process is done, the exit goes out.
/// What runs once a process's output is all written: its exit.
type Then = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Drain {
    st: Mutex<(usize, Option<Then>)>,
}

impl Drain {
    fn done(&self) {
        let f = {
            let mut s = self.st.lock().unwrap_or_else(|e| e.into_inner());
            s.0 = s.0.saturating_sub(1);
            if s.0 == 0 { s.1.take() } else { None }
        };
        if let Some(f) = f {
            f();
        }
    }
}

/// One process's stdio: its output queues, its stream threads.
pub struct ProcIo {
    /// The engine's id for the process: input goes there.
    id: String,
    stdout: Option<Arc<Queue>>,
    stderr: Option<Arc<Queue>>,
    stdin: Option<Target>,
    opener: Opener,
    cancel: Arc<AtomicBool>,
    /// stdin only: CloseIO, or the process's end.
    stdin_done: Arc<AtomicBool>,
    stdin_open: Arc<AtomicBool>,
    drain: Arc<Drain>,
    started: AtomicBool,
    input_started: AtomicBool,
    /// The streams, until `start` gives each its thread: log files open
    /// already, the other targets opened by their threads.
    #[allow(clippy::type_complexity)]
    pending: Mutex<Option<(Vec<(Arc<Queue>, Endpoint)>, Vec<(Arc<Queue>, Target)>)>>,
}

impl ProcIo {
    /// Sets up a process's stdio (`targets` from [`check`]), opening log
    /// files now. The threads start with [`ProcIo::start`], once the
    /// engine knows the process (its `id`).
    #[allow(clippy::result_large_err)]
    pub fn new(id: &str, targets: [Option<Target>; 3], terminal: bool, opener: Opener) -> Result<Arc<ProcIo>, Status> {
        let [stdin, stdout, stderr] = targets;
        let wanted = stdin.is_some() as usize + stdout.is_some() as usize + (stderr.is_some() && !terminal && stderr != stdout) as usize;
        if STREAMS.load(Ordering::Relaxed) + wanted > MAX_STREAMS {
            return Err(Status::resource_exhausted(format!("too many task streams open ({MAX_STREAMS})")));
        }
        let mut logs: Vec<(Arc<Queue>, Endpoint)> = Vec::new();
        let mut outs: Vec<(Arc<Queue>, Target)> = Vec::new();
        let mut mk = |t: &Option<Target>| -> Result<Option<Arc<Queue>>, Status> {
            let Some(t) = t else { return Ok(None) };
            let q = Arc::new(Queue::default());
            if let Target::Log(p) = t {
                logs.push((q.clone(), opener.log(p)?));
            } else {
                outs.push((q.clone(), t.clone()));
            }
            Ok(Some(q))
        };
        let out = mk(&stdout)?;
        // A terminal has one stream; the same target twice is one stream,
        // so its lines interleave as written.
        let err = if terminal { None } else if stderr == stdout { out.clone() } else { mk(&stderr)? };
        let io = Arc::new(ProcIo {
            id: id.to_owned(),
            stdout: out,
            stderr: err,
            stdin,
            opener,
            cancel: Arc::new(AtomicBool::new(false)),
            stdin_done: Arc::new(AtomicBool::new(false)),
            stdin_open: Arc::new(AtomicBool::new(false)),
            drain: Arc::new(Drain::default()),
            started: AtomicBool::new(false),
            input_started: AtomicBool::new(false),
            pending: Mutex::new(None),
        });
        io.drain.st.lock().unwrap_or_else(|e| e.into_inner()).0 = logs.len() + outs.len();
        *io.pending.lock().unwrap_or_else(|e| e.into_inner()) = Some((logs, outs));
        Ok(io)
    }

    /// Registers the process's output and starts its stream threads.
    pub fn start(self: &Arc<Self>) {
        self.start_output();
        self.start_input();
    }

    /// Registers the process's output and starts its output threads, so
    /// nothing it writes is missed. stdin waits for [`ProcIo::start_input`].
    pub fn start_output(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let (logs, outs) = self.pending.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
        lock_live().insert(self.id.clone(), self.clone());
        for (q, ep) in logs {
            self.spawn_out(q, Ok(ep));
        }
        for (q, t) in outs {
            self.spawn_out(q, Err(t));
        }
    }

    /// Starts copying the client's stdin to the process. An exec's waits
    /// until the agent runs it: input sent before is for no process.
    pub fn start_input(self: &Arc<Self>) {
        if self.input_started.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(t) = self.stdin.clone() {
            let me = self.clone();
            STREAMS.fetch_add(1, Ordering::Relaxed);
            let r = std::thread::Builder::new().name("kiri-taskio-in".into()).spawn(move || {
                me.pump_in(&t);
                STREAMS.fetch_sub(1, Ordering::Relaxed);
            });
            if r.is_err() {
                STREAMS.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn spawn_out(self: &Arc<Self>, q: Arc<Queue>, ep: Result<Endpoint, Target>) {
        let me = self.clone();
        STREAMS.fetch_add(1, Ordering::Relaxed);
        let r = std::thread::Builder::new().name("kiri-taskio-out".into()).spawn(move || {
            me.pump_out(&q, ep);
            STREAMS.fetch_sub(1, Ordering::Relaxed);
            me.drain.done();
        });
        if r.is_err() {
            STREAMS.fetch_sub(1, Ordering::Relaxed);
            self.drain.done();
        }
    }

    /// Output from the engine for this process.
    pub fn output(&self, stream: Stream, data: &[u8]) {
        let q = if stream == Stream::Stderr { &self.stderr } else { &self.stdout };
        if let Some(q) = q {
            q.push(data);
        }
    }

    /// The process has ended: its streams finish what is queued, then
    /// `f` runs (on this thread if nothing is left to write).
    pub fn finish(&self, f: Box<dyn FnOnce() + Send>) {
        self.stdin_done.store(true, Ordering::SeqCst);
        if let Some(t) = &self.stdin
            && !self.stdin_open.load(Ordering::SeqCst)
        {
            self.opener.unblock_input(t);
        }
        for q in [&self.stdout, &self.stderr].into_iter().flatten() {
            q.end();
        }
        let now = {
            let mut s = self.drain.st.lock().unwrap_or_else(|e| e.into_inner());
            if s.0 == 0 {
                Some(f)
            } else {
                s.1 = Some(f);
                None
            }
        };
        if let Some(f) = now {
            f();
        }
    }

    /// Whether the client gave the process a stdin stream.
    pub fn has_stdin(&self) -> bool {
        self.stdin.is_some()
    }

    /// CloseIO: the client has no more input.
    pub fn close_stdin(&self) {
        if self.stdin_done.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(t) = &self.stdin
            && !self.stdin_open.load(Ordering::SeqCst)
        {
            self.opener.unblock_input(t);
        }
    }

    /// The task or exec is deleted (or the daemon stops): every stream
    /// ends now, whatever is left.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.stdin_done.store(true, Ordering::SeqCst);
        if let Some(t) = &self.stdin
            && !self.stdin_open.load(Ordering::SeqCst)
        {
            self.opener.unblock_input(t);
        }
        for q in [&self.stdout, &self.stderr].into_iter().flatten() {
            q.end();
        }
        let mut l = lock_live();
        if l.get(&self.id).is_some_and(|x| std::ptr::eq(Arc::as_ptr(x), self)) {
            l.remove(&self.id);
        }
    }

    fn pump_out(&self, q: &Queue, ep: Result<Endpoint, Target>) {
        let stalled_since = |since: Instant| q.lock().ended_at.is_some_and(|t| t.max(since).elapsed() > DRAIN_STALL);
        if let Err(Target::Sink(s)) = &ep {
            self.pump_sink(q, s, &stalled_since);
            s.0.end(s.1);
            return;
        }
        let opened = Instant::now();
        let ep = match ep {
            Ok(ep) => Some(ep),
            Err(t) => match self.opener.out(&t, &self.cancel, || stalled_since(opened)) {
                Ok(ep) => ep,
                Err(e) => {
                    crate::diag::warn!("task output not opened", error = e);
                    None
                }
            },
        };
        let Some(ep) = ep else {
            // Nobody to write to: drop what comes until the end.
            self.discard(q);
            return;
        };
        set_nonblocking(ep.fd());
        let mut broken = false;
        let mut last_write: Option<Instant> = None;
        loop {
            let chunk = {
                let mut s = q.lock();
                loop {
                    if self.cancel.load(Ordering::SeqCst) {
                        return;
                    }
                    if let Some(c) = s.chunks.pop_front() {
                        s.bytes -= c.len();
                        break Some(c);
                    }
                    if s.end {
                        break None;
                    }
                    s = q.cv.wait_timeout(s, TICK).unwrap_or_else(|e| e.into_inner()).0;
                }
            };
            let Some(chunk) = chunk else {
                settle_before_close(last_write);
                return;
            };
            if broken {
                continue;
            }
            let mut off = 0;
            let mut progress = Instant::now();
            while off < chunk.len() {
                if self.cancel.load(Ordering::SeqCst) {
                    return;
                }
                // SAFETY: writing part of a buffer we own.
                let n = unsafe { libc::write(ep.fd(), chunk[off..].as_ptr().cast(), chunk.len() - off) };
                if n > 0 {
                    off += n as usize;
                    progress = Instant::now();
                    last_write = Some(progress);
                    continue;
                }
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::WouldBlock => {
                        if stalled_since(progress) {
                            DROPPED.fetch_add(chunk.len() - off, Ordering::Relaxed);
                            broken = true;
                            break;
                        }
                        wait_fd(ep.fd(), libc::POLLOUT, TICK);
                    }
                    io::ErrorKind::Interrupted => {}
                    // The client closed its end: the rest goes nowhere.
                    _ => {
                        broken = true;
                        break;
                    }
                }
            }
        }
    }

    /// Output to a sink in the daemon, as it comes.
    fn pump_sink(&self, q: &Queue, s: &SinkRef, stalled_since: &dyn Fn(Instant) -> bool) {
        let mut broken = false;
        loop {
            let chunk = {
                let mut st = q.lock();
                loop {
                    if self.cancel.load(Ordering::SeqCst) {
                        return;
                    }
                    if let Some(c) = st.chunks.pop_front() {
                        st.bytes -= c.len();
                        break Some(c);
                    }
                    if st.end {
                        break None;
                    }
                    st = q.cv.wait_timeout(st, TICK).unwrap_or_else(|e| e.into_inner()).0;
                }
            };
            let Some(chunk) = chunk else { return };
            if broken {
                DROPPED.fetch_add(chunk.len(), Ordering::Relaxed);
                continue;
            }
            let since = Instant::now();
            let give_up = || self.cancel.load(Ordering::SeqCst) || stalled_since(since);
            if s.0.write(s.1, &chunk, &give_up).is_err() {
                DROPPED.fetch_add(chunk.len(), Ordering::Relaxed);
                broken = true;
            }
        }
    }

    fn discard(&self, q: &Queue) {
        let mut s = q.lock();
        loop {
            DROPPED.fetch_add(s.bytes, Ordering::Relaxed);
            s.chunks.clear();
            s.bytes = 0;
            if s.end || self.cancel.load(Ordering::SeqCst) {
                return;
            }
            s = q.cv.wait_timeout(s, TICK).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    fn pump_in(&self, t: &Target) {
        let engine = self.opener.engine.clone();
        let ep = match self.opener.input(t) {
            Ok(ep) => ep,
            Err(e) => {
                if !self.stdin_done.load(Ordering::SeqCst) {
                    crate::diag::warn!("task stdin not opened", error = e);
                }
                return;
            }
        };
        self.stdin_open.store(true, Ordering::SeqCst);
        set_nonblocking(ep.fd());
        let mut buf = vec![0u8; 64 * 1024];
        let mut closing_since: Option<Instant> = None;
        let eof = loop {
            // CloseIO (or the end): what the client wrote already still
            // goes in, and for a moment what it is writing still (its copy
            // into the FIFO may run just behind its CloseIO); then the
            // process gets its end of input.
            if closing_since.is_none() && self.stdin_done.load(Ordering::SeqCst) {
                closing_since = Some(Instant::now());
            }
            let closing = closing_since.is_some_and(|t| t.elapsed() > CLOSE_GRACE);
            if self.cancel.load(Ordering::SeqCst) {
                break false;
            }
            // SAFETY: reading into a buffer we own.
            let n = unsafe { libc::read(ep.fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                if engine.input(&self.id, &buf[..n as usize]).is_err() {
                    break false;
                }
                continue;
            }
            if n == 0 {
                break true;
            }
            match io::Error::last_os_error().kind() {
                // poll reports a FIFO's end on Linux but not on macOS; a
                // read after each tick sees it on both.
                io::ErrorKind::WouldBlock if closing => break false,
                io::ErrorKind::WouldBlock if closing_since.is_some() => wait_fd(ep.fd(), libc::POLLIN, Duration::from_millis(20)),
                io::ErrorKind::WouldBlock => wait_fd(ep.fd(), libc::POLLIN, TICK),
                io::ErrorKind::Interrupted => {}
                _ => break true,
            }
        };
        // The client's end of input, or CloseIO: the process sees EOF. A
        // deleted task's process is gone already.
        let _ = eof;
        if !self.cancel.load(Ordering::SeqCst) {
            let _ = engine.close_stdin(&self.id);
        }
    }
}

/// Output for a process in the engine, if a task's IO wants it.
pub fn route(id: &str, stream: Stream, data: &[u8]) {
    let io = lock_live().get(id).cloned();
    if let Some(io) = io {
        io.output(stream, data);
    }
}

/// The agent's reason, without the variant around it.
fn why(e: crate::daemon::engine::Error) -> String {
    use crate::daemon::engine::Error as E;
    match e {
        E::NotFound(m) | E::Conflict(m) | E::BadRequest(m) | E::Unauthorized(m) | E::Forbidden(m) => m,
        E::Io(e) => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_strings() {
        assert_eq!(parse("").unwrap(), None);
        assert_eq!(parse("/run/fifo/x-stdout").unwrap(), Some(Target::Fifo("/run/fifo/x-stdout".into())));
        assert_eq!(parse("fifo:///run/x").unwrap(), Some(Target::Fifo("/run/x".into())));
        assert_eq!(parse("file:///tmp/log").unwrap(), Some(Target::Log("/tmp/log".into())));
        assert_eq!(parse(r"\\.\pipe\ctr-1-stdout").unwrap(), Some(Target::Pipe(r"\\.\pipe\ctr-1-stdout".into())));
        for bad in ["binary:///bin/sh?x", "binary-v2://x", "relative/fifo", "file://relative", "/a\0b"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn queues_are_bounded_and_end() {
        let q = Queue::default();
        let before = DROPPED.load(Ordering::Relaxed);
        q.push(&vec![0; QUEUE_BYTES]);
        q.push(b"over");
        assert_eq!(q.lock().bytes, QUEUE_BYTES);
        assert!(DROPPED.load(Ordering::Relaxed) >= before + 4);
        q.end();
        q.push(b"late");
        assert_eq!(q.lock().chunks.len(), 1);
    }

    #[test]
    fn host_fifo_round_trip() {
        let dir = std::env::temp_dir().join(format!("kiri-taskio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out");
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: making a FIFO at a valid path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // The client opens its reading end first, as containerd's cio does.
        let reader = std::thread::spawn({
            let path = path.clone();
            move || std::fs::read(&path).unwrap()
        });
        std::thread::sleep(Duration::from_millis(50));
        let peer = Peer { uid: 0, gid: 0, pid: None, kind: crate::daemon::peer::host_kind() };
        let f = as_peer(&peer, || open_flags(path.to_str().unwrap(), libc::O_WRONLY | libc::O_NONBLOCK, 0)).unwrap();
        must_be(&f, true).unwrap();
        assert!(must_be(&f, false).is_err());
        std::io::Write::write_all(&mut &f, b"hello").unwrap();
        drop(f);
        assert_eq!(reader.join().unwrap(), b"hello");
        // A symlink as the last component is never followed.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(open_flags(link.to_str().unwrap(), libc::O_WRONLY | libc::O_NONBLOCK, 0).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

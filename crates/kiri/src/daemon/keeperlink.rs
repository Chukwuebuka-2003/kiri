//! Non-blocking, call-ID multiplexed daemon link to one per-pod keeper
//! (design.md K14, Piece 3i-2).
//!
//! Unlike [`super::vmlink::VmLink`] (which matches replies by FIFO position and
//! closes the VM link on a timeout), a `KeeperLink`:
//! - tracks waiting RPC calls in a map keyed by `call_id`, so out-of-order
//!   replies reach their own callers and late replies after a deadline are
//!   dropped and counted without closing the link;
//! - queues only whole keeper frames (`len | kind | call_id | payload`) into a
//!   256 KiB outbox drained by one dedicated non-blocking `poll()` I/O thread,
//!   failing immediately with [`KeeperLinkError::Unavailable`] when full;
//! - leaves the link up on [`KeeperLinkError::DeadlineExceeded`], sending the
//!   corresponding undo (`Remove` after a timed-out `Run`, `Kill` after a
//!   timed-out `Exec`);
//! - reports `Closed` (not `Lost`) when the socket closes so the daemon can
//!   check liveness and re-attach a live keeper (K6).

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiri_proto::{KeeperRecord, Msg, Stream};

/// Outbox byte budget per keeper link (256 KiB; design.md K14).
pub const OUTBOX_BUDGET: usize = 256 * 1024;

/// Decoded reply to one keeper RPC call.
#[derive(Debug)]
pub enum KeeperReply {
    KeeperHello { protocol: u16, pod_id: String, pid: u32, starttime: u64 },
    Inventory(Vec<String>),
    Started { id: String, pid: u32, starting: bool },
    Ack,
    ContainerStats(kiri_proto::ContainerStats),
    Top(Vec<String>),
    NetnsPinned { path: String, inode: u64 },
    Error(String),
}

/// Unsolicited event emitted by a keeper (`call_id == 0`) or link closure.
#[derive(Debug)]
pub enum KeeperEvent<'a> {
    Output { id: &'a str, stream: Stream, data: &'a [u8] },
    Exited { id: &'a str, code: i32, oom: bool },
    InputConsumed { id: &'a str, bytes: u32 },
    Closed,
}

/// Typed error returned by [`KeeperLink`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeeperLinkError {
    /// The call's deadline expired; the link remains open.
    DeadlineExceeded,
    /// The 256 KiB outbox had no room for this whole frame; the link remains open.
    Unavailable,
    /// The keeper returned a protocol `Msg::Error`.
    Remote(String),
    /// The socket closed or encountered a fatal transport/protocol error.
    Closed(String),
}

impl std::fmt::Display for KeeperLinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeeperLinkError::DeadlineExceeded => f.write_str("keeper call deadline exceeded"),
            KeeperLinkError::Unavailable => f.write_str("keeper link outbox full (unavailable)"),
            KeeperLinkError::Remote(s) => f.write_str(s),
            KeeperLinkError::Closed(s) => write!(f, "keeper link closed: {s}"),
        }
    }
}

impl std::error::Error for KeeperLinkError {}

impl From<KeeperLinkError> for io::Error {
    fn from(e: KeeperLinkError) -> Self {
        match e {
            KeeperLinkError::DeadlineExceeded => io::Error::new(io::ErrorKind::TimedOut, e),
            KeeperLinkError::Unavailable => io::Error::new(io::ErrorKind::WouldBlock, e),
            KeeperLinkError::Remote(m) => io::Error::other(m),
            KeeperLinkError::Closed(m) => io::Error::new(io::ErrorKind::BrokenPipe, m),
        }
    }
}

struct OutboxState {
    buf: VecDeque<u8>,
    budget: usize,
    closed: bool,
    close_reason: Option<String>,
}

impl OutboxState {
    fn new(budget: usize) -> Self {
        Self { buf: VecDeque::new(), budget, closed: false, close_reason: None }
    }

    /// Enqueues a whole frame atomically if it fits within `budget`.
    fn push_whole(&mut self, frame: &[u8]) -> Result<(), KeeperLinkError> {
        if self.closed {
            return Err(KeeperLinkError::Closed(
                self.close_reason.clone().unwrap_or_else(|| "link closed".into()),
            ));
        }
        if self.buf.len().saturating_add(frame.len()) > self.budget {
            return Err(KeeperLinkError::Unavailable);
        }
        self.buf.extend(frame);
        Ok(())
    }

    fn mark_closed(&mut self, reason: String) {
        self.closed = true;
        if self.close_reason.is_none() {
            self.close_reason = Some(reason);
        }
    }
}

struct Shared {
    next_id: AtomicU64,
    late_replies: AtomicU64,
    closed: AtomicBool,
    outbox: Mutex<OutboxState>,
    pending: Mutex<HashMap<u64, SyncSender<Result<KeeperReply, KeeperLinkError>>>>,
    wake_w: OwnedFd,
}

impl Shared {
    fn wake(&self) {
        let b = [1u8];
        // SAFETY: non-blocking write of 1 byte to our wake pipe.
        unsafe {
            libc::write(self.wake_w.as_raw_fd(), b.as_ptr().cast(), 1);
        }
    }
}

/// Non-blocking, call-ID multiplexed link to one pod keeper.
pub struct KeeperLink {
    pod_id: String,
    shared: Arc<Shared>,
    io_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for KeeperLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeeperLink")
            .field("pod_id", &self.pod_id)
            .field("closed", &self.is_closed())
            .field("late_replies", &self.late_replies())
            .finish()
    }
}

impl KeeperLink {
    /// Wraps an already-connected (and verified) keeper `UnixStream`, spawning
    /// its single non-blocking `poll()` I/O thread.
    pub fn new<F>(pod_id: String, stream: UnixStream, on_event: F) -> io::Result<Arc<Self>>
    where
        F: Fn(KeeperEvent<'_>) + Send + 'static,
    {
        Self::with_budget(pod_id, stream, OUTBOX_BUDGET, on_event)
    }

    /// Variant with a configurable outbox budget (used in unit tests).
    pub fn with_budget<F>(pod_id: String, stream: UnixStream, budget: usize, on_event: F) -> io::Result<Arc<Self>>
    where
        F: Fn(KeeperEvent<'_>) + Send + 'static,
    {
        stream.set_nonblocking(true)?;
        let (wake_r, wake_w) = make_nonblocking_pipe()?;
        let shared = Arc::new(Shared {
            next_id: AtomicU64::new(1),
            late_replies: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            outbox: Mutex::new(OutboxState::new(budget)),
            pending: Mutex::new(HashMap::new()),
            wake_w,
        });
        let bg = shared.clone();
        let thread_name = format!("kiri-klink-{}", &pod_id[..pod_id.len().min(8)]);
        let handle = std::thread::Builder::new().name(thread_name).spawn(move || {
            io_loop(stream, wake_r, bg, on_event);
        })?;
        Ok(Arc::new(Self { pod_id, shared, io_thread: Mutex::new(Some(handle)) }))
    }

    pub fn pod_id(&self) -> &str {
        &self.pod_id
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Number of replies received for calls whose deadline had already passed.
    pub fn late_replies(&self) -> u64 {
        self.shared.late_replies.load(Ordering::Relaxed)
    }

    /// Current buffered bytes waiting in the outbox.
    pub fn outbox_len(&self) -> usize {
        self.shared.outbox.lock().unwrap_or_else(|e| e.into_inner()).buf.len()
    }

    /// Closes the link cleanly, waking the I/O thread so it exits.
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        {
            let mut ob = self.shared.outbox.lock().unwrap_or_else(|e| e.into_inner());
            ob.mark_closed("closed by caller".into());
        }
        self.shared.wake();
    }

    /// Sends a request expecting a reply matched by `call_id`, failing with
    /// [`KeeperLinkError::DeadlineExceeded`] (leaving the link open) if `timeout`
    /// elapses, or [`KeeperLinkError::Unavailable`] if the outbox is full.
    pub fn call(&self, encode_plain: impl FnOnce(&mut Vec<u8>), timeout: Duration) -> Result<KeeperReply, KeeperLinkError> {
        let call_id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let mut plain = Vec::with_capacity(128);
        encode_plain(&mut plain);
        let mut wire = Vec::with_capacity(plain.len() + 8);
        kiri_proto::wrap_keeper_frame(call_id, &plain, &mut wire);

        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut pending = self.shared.pending.lock().unwrap_or_else(|e| e.into_inner());
            let mut ob = self.shared.outbox.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = ob.push_whole(&wire) {
                return Err(e);
            }
            pending.insert(call_id, tx);
        }
        self.shared.wake();

        match rx.recv_timeout(timeout) {
            Ok(Ok(KeeperReply::Error(msg))) => Err(KeeperLinkError::Remote(msg)),
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Timeout) => {
                // Remove waiter from map; if a late reply arrives later, the I/O
                // thread will drop and count it without closing the link.
                self.shared.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&call_id);
                Err(KeeperLinkError::DeadlineExceeded)
            }
            Err(RecvTimeoutError::Disconnected) => Err(KeeperLinkError::Closed("keeper link closed".into())),
        }
    }

    /// Queues a fire-and-forget frame (`Kill`, `Remove`, `Input`, `CloseStdin`,
    /// `Resize`, `CancelStart`) without waiting for a reply.
    pub fn notify(&self, encode_plain: impl FnOnce(&mut Vec<u8>)) -> Result<(), KeeperLinkError> {
        let mut plain = Vec::with_capacity(64);
        encode_plain(&mut plain);
        let mut wire = Vec::with_capacity(plain.len() + 8);
        kiri_proto::wrap_keeper_frame(0, &plain, &mut wire);
        {
            let mut ob = self.shared.outbox.lock().unwrap_or_else(|e| e.into_inner());
            ob.push_whole(&wire)?;
        }
        self.shared.wake();
        Ok(())
    }

    /// Sends `Attach` and validates the returned `KeeperHello`.
    pub fn attach(&self, expected: Option<&KeeperRecord>, timeout: Duration) -> Result<(u16, String, u32, u64), KeeperLinkError> {
        match self.call(|o| Msg::Attach.encode(o), timeout)? {
            KeeperReply::KeeperHello { protocol, pod_id, pid, starttime } => {
                if let Some(rec) = expected
                    && (pod_id != rec.pod_id || pid != rec.pid || starttime != rec.starttime)
                {
                    return Err(KeeperLinkError::Remote(format!(
                        "keeper hello mismatch: got ({pod_id}, {pid}, {starttime}), expected ({}, {}, {})",
                        rec.pod_id, rec.pid, rec.starttime
                    )));
                }
                Ok((protocol, pod_id, pid, starttime))
            }
            other => Err(KeeperLinkError::Remote(format!("expected KeeperHello, got {other:?}"))),
        }
    }

    pub fn inventory(&self, timeout: Duration) -> Result<Vec<String>, KeeperLinkError> {
        match self.call(|o| Msg::InventoryQuery.encode(o), timeout)? {
            KeeperReply::Inventory(lines) => Ok(lines),
            other => Err(KeeperLinkError::Remote(format!("expected Inventory, got {other:?}"))),
        }
    }

    pub fn inventory_entries(&self, timeout: Duration) -> Result<Vec<kiri_proto::KeeperInventoryEntry>, KeeperLinkError> {
        let lines = self.inventory(timeout)?;
        Ok(lines
            .iter()
            .filter_map(|l| kiri_proto::KeeperInventoryEntry::parse_line(l))
            .collect())
    }

    /// Sends `Resume` after adoption checks complete so the keeper flushes kept
    /// exits and resumes live exit reporting (design.md K5, Piece 3c-1).
    pub fn resume(&self, timeout: Duration) -> Result<(), KeeperLinkError> {
        match self.call(|o| Msg::Resume.encode(o), timeout)? {
            KeeperReply::Ack => Ok(()),
            other => Err(KeeperLinkError::Remote(format!("expected Ack for Resume, got {other:?}"))),
        }
    }

    /// Sends `Run` with deadline `timeout`. On `DeadlineExceeded`, leaves the
    /// link open and queues a best-effort undo `Remove { id }` (design.md 3i-2).
    pub fn run(&self, id: &str, encode_run: impl FnOnce(&mut Vec<u8>), timeout: Duration) -> Result<(u32, bool), KeeperLinkError> {
        match self.call(encode_run, timeout) {
            Ok(KeeperReply::Started { pid, starting, .. }) => Ok((pid, starting)),
            Ok(other) => Err(KeeperLinkError::Remote(format!("expected Started, got {other:?}"))),
            Err(KeeperLinkError::DeadlineExceeded) => {
                let _ = self.notify(|o| Msg::Kill { id, signal: 9 }.encode(o));
                let _ = self.notify(|o| Msg::Remove { id }.encode(o));
                Err(KeeperLinkError::DeadlineExceeded)
            }
            Err(e) => Err(e),
        }
    }

    /// Sends `Exec` with deadline `timeout`. On `DeadlineExceeded`, leaves the
    /// link open and queues a best-effort undo `Kill { id: exec_id, signal: 9 }`
    /// (design.md 3i-2).
    pub fn exec(&self, exec_id: &str, encode_exec: impl FnOnce(&mut Vec<u8>), timeout: Duration) -> Result<u32, KeeperLinkError> {
        match self.call(encode_exec, timeout) {
            Ok(KeeperReply::Started { pid, .. }) => Ok(pid),
            Ok(other) => Err(KeeperLinkError::Remote(format!("expected Started, got {other:?}"))),
            Err(KeeperLinkError::DeadlineExceeded) => {
                let _ = self.notify(|o| Msg::Kill { id: exec_id, signal: 9 }.encode(o));
                Err(KeeperLinkError::DeadlineExceeded)
            }
            Err(e) => Err(e),
        }
    }

    pub fn await_start(&self, id: &str, timeout: Duration) -> Result<(u32, bool), KeeperLinkError> {
        match self.call(|o| Msg::AwaitStart { id }.encode(o), timeout)? {
            KeeperReply::Started { pid, starting, .. } => Ok((pid, starting)),
            other => Err(KeeperLinkError::Remote(format!("expected Started, got {other:?}"))),
        }
    }

    pub fn cancel_start(&self, id: &str) -> Result<(), KeeperLinkError> {
        self.notify(|o| Msg::CancelStart { id }.encode(o))
    }

    pub fn start_exec(&self, id: &str, timeout: Duration) -> Result<(), KeeperLinkError> {
        self.ack(|o| Msg::StartExec { id }.encode(o), timeout)
    }

    pub fn go(&self, id: &str, timeout: Duration) -> Result<(), KeeperLinkError> {
        self.ack(|o| Msg::Go { id }.encode(o), timeout)
    }

    pub fn kill(&self, id: &str, signal: u32) -> Result<(), KeeperLinkError> {
        self.notify(|o| Msg::Kill { id, signal }.encode(o))
    }

    pub fn remove(&self, id: &str) -> Result<(), KeeperLinkError> {
        self.notify(|o| Msg::Remove { id }.encode(o))
    }

    pub fn input(&self, id: &str, data: &[u8]) -> Result<(), KeeperLinkError> {
        self.notify(|o| Msg::Input { id, data }.encode(o))
    }

    pub fn close_stdin(&self, id: &str) -> Result<(), KeeperLinkError> {
        self.notify(|o| Msg::CloseStdin { id }.encode(o))
    }

    pub fn resize(&self, id: &str, rows: u16, cols: u16) -> Result<(), KeeperLinkError> {
        self.notify(|o| Msg::Resize { id, rows, cols }.encode(o))
    }

    pub fn update(&self, id: &str, limits: kiri_proto::Limits, timeout: Duration) -> Result<(), KeeperLinkError> {
        self.ack(|o| Msg::Update { id, limits }.encode(o), timeout)
    }

    pub fn freeze(&self, id: &str, frozen: bool, timeout: Duration) -> Result<(), KeeperLinkError> {
        self.ack(|o| Msg::Freeze { id, frozen }.encode(o), timeout)
    }

    pub fn stats(&self, id: &str, timeout: Duration) -> Result<kiri_proto::ContainerStats, KeeperLinkError> {
        match self.call(|o| Msg::StatsQuery { id }.encode(o), timeout)? {
            KeeperReply::ContainerStats(s) => Ok(s),
            other => Err(KeeperLinkError::Remote(format!("expected ContainerStats, got {other:?}"))),
        }
    }

    pub fn top(&self, id: &str, timeout: Duration) -> Result<Vec<String>, KeeperLinkError> {
        match self.call(|o| Msg::TopQuery { id }.encode(o), timeout)? {
            KeeperReply::Top(lines) => Ok(lines),
            other => Err(KeeperLinkError::Remote(format!("expected Top, got {other:?}"))),
        }
    }

    pub fn netns_pin(&self, timeout: Duration) -> Result<(String, u64), KeeperLinkError> {
        let pod_id = self.pod_id.as_str();
        match self.call(|o| Msg::NetnsPin { pod_id }.encode(o), timeout)? {
            KeeperReply::NetnsPinned { path, inode } => Ok((path, inode)),
            other => Err(KeeperLinkError::Remote(format!("expected NetnsPinned, got {other:?}"))),
        }
    }

    pub fn netns_unpin(&self, timeout: Duration) -> Result<(), KeeperLinkError> {
        let pod_id = self.pod_id.as_str();
        self.ack(|o| Msg::NetnsUnpin { pod_id }.encode(o), timeout)
    }

    pub fn reopen_log(&self, id: &str, timeout: Duration) -> Result<(), KeeperLinkError> {
        self.ack(|o| Msg::ReopenLog { id }.encode(o), timeout)
    }

    pub fn shutdown(&self, timeout: Duration) -> Result<(), KeeperLinkError> {
        self.ack(|o| Msg::Shutdown.encode(o), timeout)
    }

    fn ack(&self, encode: impl FnOnce(&mut Vec<u8>), timeout: Duration) -> Result<(), KeeperLinkError> {
        match self.call(encode, timeout)? {
            KeeperReply::Ack => Ok(()),
            other => Err(KeeperLinkError::Remote(format!("expected Ack, got {other:?}"))),
        }
    }
}

impl Drop for KeeperLink {
    fn drop(&mut self) {
        self.close();
        if let Some(h) = self.io_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
    }
}

fn io_loop<F>(mut stream: UnixStream, wake_r: OwnedFd, shared: Arc<Shared>, on_event: F)
where
    F: Fn(KeeperEvent<'_>),
{
    let sfd = stream.as_raw_fd();
    let wfd = wake_r.as_raw_fd();
    let mut read_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut plain_scratch: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    let close_reason = 'io: loop {
        if shared.closed.load(Ordering::Acquire) {
            break 'io "closed".to_owned();
        }
        let want_write = !shared.outbox.lock().unwrap_or_else(|e| e.into_inner()).buf.is_empty();
        let mut s_ev = libc::POLLIN;
        if want_write {
            s_ev |= libc::POLLOUT;
        }
        let mut pfds = [
            libc::pollfd { fd: wfd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: sfd, events: s_ev, revents: 0 },
        ];
        // SAFETY: valid 2-element pollfd slice.
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break 'io format!("poll: {e}");
        }

        // Drain wake pipe.
        if pfds[0].revents & libc::POLLIN != 0 {
            let mut drain = [0u8; 64];
            // SAFETY: non-blocking read from wake pipe.
            while unsafe { libc::read(wfd, drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
        }
        if shared.closed.load(Ordering::Acquire) {
            break 'io "closed".to_owned();
        }

        // Non-blocking flush of queued whole frames.
        {
            let mut ob = shared.outbox.lock().unwrap_or_else(|e| e.into_inner());
            while !ob.buf.is_empty() {
                let (front, _) = ob.buf.as_slices();
                match send_nonblocking(sfd, front) {
                    Ok(Some(0)) => break 'io "peer closed on write".to_owned(),
                    Ok(Some(n)) => {
                        ob.buf.drain(..n);
                    }
                    Ok(None) => break,
                    Err(e) => break 'io format!("write: {e}"),
                }
            }
        }

        // Non-blocking read and dispatch of incoming keeper frames.
        if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut peer_eof = false;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => {
                        peer_eof = true;
                        break;
                    }
                    Ok(n) => {
                        if read_buf.len() + n > kiri_proto::MAX_FRAME * 2 {
                            break 'io "read buffer overflow".to_owned();
                        }
                        read_buf.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => break 'io format!("read: {e}"),
                }
            }

            while read_buf.len() >= 4 {
                let hdr: [u8; 4] = read_buf[..4].try_into().unwrap();
                let len = match kiri_proto::keeper_frame_len(&hdr) {
                    Ok(l) => l,
                    Err(e) => break 'io format!("bad frame length: {e:?}"),
                };
                if read_buf.len() < len {
                    break;
                }
                let raw: Vec<u8> = read_buf.drain(..len).collect();
                let (call_id, msg) = match kiri_proto::decode_keeper_frame(&raw, &mut plain_scratch) {
                    Ok(decoded) => decoded,
                    Err(e) => break 'io format!("bad keeper frame: {e:?}"),
                };
                if call_id == 0 {
                    match msg {
                        Msg::Output { id, stream, data } => on_event(KeeperEvent::Output { id, stream, data }),
                        Msg::Exited(e) => on_event(KeeperEvent::Exited { id: e.id, code: e.code, oom: e.oom_killed }),
                        Msg::InputConsumed { id, bytes } => on_event(KeeperEvent::InputConsumed { id, bytes }),
                        _ => {}
                    }
                } else {
                    let reply = match msg {
                        Msg::KeeperHello { protocol, pod_id, pid, starttime } => {
                            KeeperReply::KeeperHello { protocol, pod_id: pod_id.to_owned(), pid, starttime }
                        }
                        Msg::Inventory(list) => KeeperReply::Inventory(list.iter().map(str::to_owned).collect()),
                        Msg::Started { id, pid, starting } => KeeperReply::Started { id: id.to_owned(), pid, starting },
                        Msg::Ack => KeeperReply::Ack,
                        Msg::ContainerStats(s) => KeeperReply::ContainerStats(s),
                        Msg::Top(lines) => KeeperReply::Top(lines.iter().map(str::to_owned).collect()),
                        Msg::NetnsPinned { path, inode } => KeeperReply::NetnsPinned { path: path.to_owned(), inode },
                        Msg::Error(e) => KeeperReply::Error(e.to_owned()),
                        other => KeeperReply::Error(format!("unexpected keeper reply: {other:?}")),
                    };
                    let waiter = shared.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&call_id);
                    if let Some(tx) = waiter {
                        let _ = tx.send(Ok(reply));
                    } else {
                        // Late reply after caller's deadline: drop and count (design.md K14).
                        shared.late_replies.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            if peer_eof {
                break 'io "eof".to_owned();
            }
        }
    };

    shared.closed.store(true, Ordering::Release);
    {
        let mut ob = shared.outbox.lock().unwrap_or_else(|e| e.into_inner());
        ob.mark_closed(close_reason.clone());
    }
    let waiters: Vec<_> = shared
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain()
        .map(|(_, tx)| tx)
        .collect();
    for tx in waiters {
        let _ = tx.send(Err(KeeperLinkError::Closed(close_reason.clone())));
    }
    on_event(KeeperEvent::Closed);
}

fn send_nonblocking(fd: RawFd, data: &[u8]) -> io::Result<Option<usize>> {
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::MSG_DONTWAIT;
    loop {
        // SAFETY: `data` is a valid readable slice and `fd` is an open socket.
        let n = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), flags) };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => return Ok(None),
            _ => return Err(err),
        }
    }
}

fn make_nonblocking_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` is a valid 2-int array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for &fd in &fds {
        // SAFETY: setting CLOEXEC and NONBLOCK on freshly opened pipe fds.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let fl = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    // SAFETY: ownership transferred to `OwnedFd`.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn read_kframe(stream: &mut UnixStream) -> (u64, Vec<u8>) {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).unwrap();
        let len = kiri_proto::keeper_frame_len(&hdr).unwrap();
        let mut raw = vec![0u8; len];
        raw[..4].copy_from_slice(&hdr);
        stream.read_exact(&mut raw[4..]).unwrap();
        let mut plain = Vec::new();
        let (cid, _) = kiri_proto::unwrap_keeper_frame(&raw, &mut plain).unwrap();
        (cid, plain)
    }

    fn write_kframe(stream: &mut UnixStream, call_id: u64, msg: Msg<'_>) {
        let mut wire = Vec::new();
        kiri_proto::encode_keeper_msg(call_id, msg, &mut wire);
        stream.write_all(&wire).unwrap();
    }

    #[test]
    fn late_reply_is_dropped_and_counted_and_next_call_succeeds() {
        let (client, mut fake_keeper) = UnixStream::pair().unwrap();
        let link = KeeperLink::new("a".repeat(64), client, |_| {}).unwrap();

        let keeper_thread = std::thread::spawn(move || {
            // 1. Slow call: wait 150 ms before answering (caller's deadline is 50 ms).
            let (cid1, plain1) = read_kframe(&mut fake_keeper);
            assert!(matches!(kiri_proto::decode(&plain1).unwrap(), Msg::InventoryQuery));
            std::thread::sleep(Duration::from_millis(150));
            let mut inv = Vec::new();
            kiri_proto::encode_inventory::<&str>(&mut inv, &["late"]);
            let mut wire = Vec::new();
            kiri_proto::wrap_keeper_frame(cid1, &inv, &mut wire);
            fake_keeper.write_all(&wire).unwrap();

            // 2. Second call on the SAME link must still succeed!
            let (cid2, plain2) = read_kframe(&mut fake_keeper);
            assert!(matches!(kiri_proto::decode(&plain2).unwrap(), Msg::InventoryQuery));
            let mut inv2 = Vec::new();
            kiri_proto::encode_inventory::<&str>(&mut inv2, &["fresh"]);
            kiri_proto::wrap_keeper_frame(cid2, &inv2, &mut wire);
            fake_keeper.write_all(&wire).unwrap();
        });

        let err = link.inventory(Duration::from_millis(50)).unwrap_err();
        assert_eq!(err, KeeperLinkError::DeadlineExceeded);
        assert!(!link.is_closed(), "timeout must leave keeper link open");

        // Wait for the late reply to arrive and be dropped/counted.
        std::thread::sleep(Duration::from_millis(180));
        assert_eq!(link.late_replies(), 1, "late reply must be counted");

        // Next call on the same link succeeds cleanly.
        let got = link.inventory(Duration::from_secs(2)).unwrap();
        assert_eq!(got, vec!["fresh"]);

        keeper_thread.join().unwrap();
    }

    #[test]
    fn out_of_order_replies_reach_their_own_callers() {
        let (client, mut fake_keeper) = UnixStream::pair().unwrap();
        let link = KeeperLink::new("b".repeat(64), client, |_| {}).unwrap();

        let keeper_thread = std::thread::spawn(move || {
            // Read two distinct requests before answering EITHER, then answer
            // "second" BEFORE "first" using each request's exact call_id!
            let mut by_id: HashMap<String, u64> = HashMap::new();
            for _ in 0..2 {
                let (cid, plain) = read_kframe(&mut fake_keeper);
                match kiri_proto::decode(&plain).unwrap() {
                    Msg::TopQuery { id } => {
                        by_id.insert(id.to_owned(), cid);
                    }
                    other => panic!("unexpected req: {other:?}"),
                }
            }
            let cid_first = by_id["first"];
            let cid_second = by_id["second"];
            assert_ne!(cid_first, cid_second);

            let mut plain = Vec::new();
            let mut wire = Vec::new();
            kiri_proto::encode_top(&mut plain, &["reply-for-second"]);
            kiri_proto::wrap_keeper_frame(cid_second, &plain, &mut wire);
            fake_keeper.write_all(&wire).unwrap();

            plain.clear();
            kiri_proto::encode_top(&mut plain, &["reply-for-first"]);
            kiri_proto::wrap_keeper_frame(cid_first, &plain, &mut wire);
            fake_keeper.write_all(&wire).unwrap();
        });

        let l1 = link.clone();
        let t1 = std::thread::spawn(move || l1.top("first", Duration::from_secs(2)).unwrap());
        let l2 = link.clone();
        let t2 = std::thread::spawn(move || l2.top("second", Duration::from_secs(2)).unwrap());

        assert_eq!(t1.join().unwrap(), vec!["reply-for-first"]);
        assert_eq!(t2.join().unwrap(), vec!["reply-for-second"]);
        keeper_thread.join().unwrap();
    }

    #[test]
    fn full_outbox_returns_unavailable_emits_whole_frames_only_and_stays_open() {
        let (client, mut fake_keeper) = UnixStream::pair().unwrap();
        // Use a small 8 KiB outbox budget for a deterministic test regardless of
        // kernel Unix socket buffer size.
        let link = KeeperLink::with_budget("c".repeat(64), client, 8 * 1024, |_| {}).unwrap();

        // Fill kernel send buffer + outbox without the fake keeper reading a byte.
        let payload = vec![b'z'; 2048];
        let mut accepted = 0usize;
        let mut saw_unavailable = false;
        for _ in 0..512 {
            match link.input("c1", &payload) {
                Ok(()) => accepted += 1,
                Err(KeeperLinkError::Unavailable) => {
                    saw_unavailable = true;
                    break;
                }
                Err(other) => panic!("unexpected error while filling outbox: {other:?}"),
            }
        }
        assert!(accepted > 0);
        assert!(saw_unavailable, "full outbox must fail with Unavailable");
        assert!(!link.is_closed(), "full outbox must leave link open");

        // Now fake keeper resumes reading: every single frame on the wire must
        // decode as an intact whole frame, and a subsequent RPC must succeed!
        let keeper_thread = std::thread::spawn(move || {
            for _ in 0..accepted {
                let (cid, plain) = read_kframe(&mut fake_keeper);
                assert_eq!(cid, 0);
                match kiri_proto::decode(&plain).unwrap() {
                    Msg::Input { id: "c1", data } => assert_eq!(data.len(), 2048),
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            let (cid, plain) = read_kframe(&mut fake_keeper);
            assert!(matches!(kiri_proto::decode(&plain).unwrap(), Msg::Shutdown));
            write_kframe(&mut fake_keeper, cid, Msg::Ack);
        });

        // Wait briefly for the outbox to drain, then send Shutdown RPC.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while link.outbox_len() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        link.shutdown(Duration::from_secs(2)).unwrap();
        keeper_thread.join().unwrap();
    }

    #[test]
    fn timed_out_run_sends_remove_and_timed_out_exec_sends_kill() {
        let (client, mut fake_keeper) = UnixStream::pair().unwrap();
        let link = KeeperLink::new("d".repeat(64), client, |_| {}).unwrap();

        let keeper_thread = std::thread::spawn(move || {
            // 1. Timed-out Run (never answered) -> must be followed by Kill + Remove for "ctr-1".
            let (_run_cid, _run_plain) = read_kframe(&mut fake_keeper);
            let mut saw_remove = false;
            for _ in 0..2 {
                let (cid, plain) = read_kframe(&mut fake_keeper);
                assert_eq!(cid, 0);
                if matches!(kiri_proto::decode(&plain).unwrap(), Msg::Remove { id: "ctr-1" }) {
                    saw_remove = true;
                }
            }
            assert!(saw_remove, "timed-out Run must be followed by Remove(ctr-1)");

            // 2. Timed-out Exec (never answered) -> must be followed by Kill(exec-1, 9).
            let (_exec_cid, _exec_plain) = read_kframe(&mut fake_keeper);
            let (cid, plain) = read_kframe(&mut fake_keeper);
            assert_eq!(cid, 0);
            assert_eq!(kiri_proto::decode(&plain).unwrap(), Msg::Kill { id: "exec-1", signal: 9 });
        });

        let err = link
            .run("ctr-1", |o| Msg::AwaitStart { id: "ctr-1" }.encode(o), Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(err, KeeperLinkError::DeadlineExceeded);

        let err = link
            .exec("exec-1", |o| Msg::StartExec { id: "exec-1" }.encode(o), Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(err, KeeperLinkError::DeadlineExceeded);

        keeper_thread.join().unwrap();
    }
}

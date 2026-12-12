//! Non-allocating dedicated CRI log-writer thread for per-pod keepers
//! (design.md K4, P3, R2, R3, Piece 3l-2).
//!
//! Safety and liveness invariants:
//! - Runs on one dedicated thread with a 64 KiB stack and all signals blocked.
//! - NEVER allocates, frees, reallocates, locks a mutex, or prints on the
//!   writer thread so raw `clone3` forks from the keeper's loop thread can
//!   never inherit a held allocator or stdio lock (R3).
//! - Every `StreamSlot` (64 KiB SPSC byte ring + 16 KiB `PendingLine`),
//!   `ContainerLogTarget` (with `CString` paths), and 32 KiB formatting buffer
//!   is allocated by the loop thread before being handed over, and returned on
//!   the completion/return ring for the loop thread to close and free.
//! - Log opens and reopens run on the writer thread with `O_PATH | O_DIRECTORY`
//!   root `(dev, ino, uid)` checks and `openat2(RESOLVE_BENEATH |
//!   RESOLVE_NO_SYMLINKS)` with `O_CLOEXEC`, so a frozen `/var/log` never
//!   stalls the keeper loop or leaks fds into cloned containers.

use std::cell::UnsafeCell;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::thread::JoinHandle;

use kiri_proto::Stream;
use kiri_proto::crilog::{MAX_FORMATTED_LINE, PendingLine, RFC3339_UTC_LEN, format_rfc3339_utc};

/// Per-stream SPSC byte ring capacity (64 KiB; design.md K4).
pub const STREAM_RING_CAP: usize = 64 * 1024;
const STREAM_RING_MASK: usize = STREAM_RING_CAP - 1;

const CMD_RING_CAP: usize = 256;
const CMD_RING_MASK: usize = CMD_RING_CAP - 1;

const EVT_RING_CAP: usize = 512;
const EVT_RING_MASK: usize = EVT_RING_CAP - 1;

/// Maximum simultaneously tracked container log targets per pod keeper.
pub const MAX_CONTAINERS: usize = 128;
const MAX_STREAMS: usize = 256;

const OUT_BUF_LEN: usize = MAX_FORMATTED_LINE * 2;

const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Optional test hook: when non-zero, records the writer thread's Linux TID
/// right before it enters its zero-allocation loop.
static WRITER_TID: AtomicI32 = AtomicI32::new(0);

#[allow(dead_code)]
pub fn writer_tid() -> i32 {
    WRITER_TID.load(Ordering::Acquire)
}

/// Per-stream (stdout or stderr) 64 KiB lock-free SPSC byte ring + 16 KiB
/// partial-line buffer. Allocated on the loop thread; freed ONLY on the loop
/// thread after the writer returns it via [`WriterEvent::FreeStream`].
pub struct StreamSlot {
    ring: UnsafeCell<[u8; STREAM_RING_CAP]>,
    head: AtomicUsize,
    tail: AtomicUsize,
    eof: AtomicBool,
    stream: Stream,
    ctr_slot: usize,
    pending: UnsafeCell<PendingLine>,
}

// SAFETY: `ring` is accessed strictly as a single-producer (loop) /
// single-consumer (writer) ring synchronized by Acquire/Release on `head`/`tail`.
// `pending` is accessed exclusively by the writer thread while attached.
unsafe impl Sync for StreamSlot {}

impl StreamSlot {
    fn new(stream: Stream, ctr_slot: usize) -> Box<Self> {
        Box::new(Self {
            ring: UnsafeCell::new([0u8; STREAM_RING_CAP]),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            eof: AtomicBool::new(false),
            stream,
            ctr_slot,
            pending: UnsafeCell::new(PendingLine::new()),
        })
    }

    /// Bytes of free room available to the loop producer right now.
    #[inline]
    pub fn free_space(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Relaxed);
        let used = tail.wrapping_sub(head) & STREAM_RING_MASK;
        (STREAM_RING_CAP - 1).saturating_sub(used)
    }

    /// Loop-side non-blocking push of up to `free_space()` bytes. Returns bytes pushed.
    pub fn push(&self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Relaxed);
        let used = tail.wrapping_sub(head) & STREAM_RING_MASK;
        let avail = (STREAM_RING_CAP - 1).saturating_sub(used);
        let n = data.len().min(avail);
        if n == 0 {
            return 0;
        }
        // SAFETY: only the loop writes `[tail .. tail + n)` and the writer
        // never reads past `tail` until our Release store below.
        let ring = unsafe { &mut *self.ring.get() };
        let first = n.min(STREAM_RING_CAP - tail);
        ring[tail..tail + first].copy_from_slice(&data[..first]);
        if n > first {
            ring[..n - first].copy_from_slice(&data[first..n]);
        }
        self.tail.store((tail + n) & STREAM_RING_MASK, Ordering::Release);
        n
    }

    /// Marks the container pipe closed (EOF). The writer drains any remaining
    /// buffered bytes, flushes `pending` with `end = true`, and returns this slot.
    pub fn mark_eof(&self) {
        self.eof.store(true, Ordering::Release);
    }

    /// Writer-side lock-free pop into `dst`. Returns number of bytes copied.
    fn pop_into(&self, dst: &mut [u8]) -> usize {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Relaxed);
        let used = tail.wrapping_sub(head) & STREAM_RING_MASK;
        let n = used.min(dst.len());
        if n == 0 {
            return 0;
        }
        // SAFETY: only the writer reads `[head .. head + n)` and the loop
        // never overwrites it until our Release store below.
        let ring = unsafe { &*self.ring.get() };
        let first = n.min(STREAM_RING_CAP - head);
        dst[..first].copy_from_slice(&ring[head..head + first]);
        if n > first {
            dst[first..n].copy_from_slice(&ring[..n - first]);
        }
        self.head.store((head + n) & STREAM_RING_MASK, Ordering::Release);
        n
    }

    #[inline]
    fn has_data(&self) -> bool {
        self.tail.load(Ordering::Acquire) != self.head.load(Ordering::Relaxed)
    }
}

/// Pre-allocated per-container log target handed to the writer thread and
/// returned to the loop thread on retire for freeing.
pub struct ContainerLogTarget {
    root_c: *mut libc::c_char,
    rel_c: *mut libc::c_char,
    root_dev: u64,
    root_ino: u64,
    fd: RawFd,
    retired: bool,
    pub bytes_written: AtomicU64,
    pub bytes_dropped: AtomicU64,
}

// SAFETY: `root_c`/`rel_c` are immutable C strings freed only on the loop thread
// after the writer returns the pointer; `fd`/`retired` are owned exclusively by
// the writer while attached.
unsafe impl Send for ContainerLogTarget {}
unsafe impl Sync for ContainerLogTarget {}

impl ContainerLogTarget {
    fn new(root: &Path, root_dev: u64, root_ino: u64, rel: &str) -> io::Result<Box<Self>> {
        let root_cs = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "log root contains NUL"))?;
        let rel_cs = CString::new(rel.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "log rel path contains NUL"))?;
        Ok(Box::new(Self {
            root_c: root_cs.into_raw(),
            rel_c: rel_cs.into_raw(),
            root_dev,
            root_ino,
            fd: -1,
            retired: false,
            bytes_written: AtomicU64::new(0),
            bytes_dropped: AtomicU64::new(0),
        }))
    }
}

/// Loop -> Writer command. `Copy` so the fixed SPSC ring never allocates/drops.
#[derive(Clone, Copy)]
enum WriterCmd {
    None,
    Open {
        slot: usize,
        ctr_ptr: *mut ContainerLogTarget,
        call_id: u64,
    },
    AttachStream {
        stream_ptr: *mut StreamSlot,
    },
    Reopen {
        slot: usize,
        call_id: u64,
    },
    RetireContainer {
        slot: usize,
    },
    Shutdown,
}

// SAFETY: raw pointers are transferred with unique ownership between loop and writer.
unsafe impl Send for WriterCmd {}

/// Writer -> Loop completion or resource return. `Copy` (zero drop on writer).
#[derive(Clone, Copy)]
enum WriterEvt {
    None,
    OpenDone {
        slot: usize,
        call_id: u64,
        errno: i32,
    },
    ReopenDone {
        slot: usize,
        call_id: u64,
        errno: i32,
    },
    CloseFd(RawFd),
    FreeStream(*mut StreamSlot),
    FreeContainer(*mut ContainerLogTarget),
    SpaceFreed,
}

// SAFETY: raw pointers are returned with unique ownership back to the loop.
unsafe impl Send for WriterEvt {}

/// Public completion delivered to the keeper loop when an async log open or
/// reopen finishes on the writer thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogCompletion {
    Opened { slot: usize, call_id: u64, errno: i32 },
    Reopened { slot: usize, call_id: u64, errno: i32 },
}

struct SharedRings {
    cmd_buf: UnsafeCell<[WriterCmd; CMD_RING_CAP]>,
    cmd_head: AtomicUsize,
    cmd_tail: AtomicUsize,

    evt_buf: UnsafeCell<[WriterEvt; EVT_RING_CAP]>,
    evt_head: AtomicUsize,
    evt_tail: AtomicUsize,

    to_writer_efd: RawFd,
    to_loop_efd: RawFd,
    out_buf: UnsafeCell<[u8; OUT_BUF_LEN]>,
    read_tmp: UnsafeCell<[u8; 8192]>,
    euid: u32,
}

// SAFETY: SPSC rings synchronized via Acquire/Release atomics; `out_buf` and
// `read_tmp` are owned exclusively by the writer thread for its lifetime.
unsafe impl Sync for SharedRings {}

impl SharedRings {
    fn push_cmd(&self, cmd: WriterCmd) -> bool {
        let head = self.cmd_head.load(Ordering::Acquire);
        let tail = self.cmd_tail.load(Ordering::Relaxed);
        let next = (tail + 1) & CMD_RING_MASK;
        if next == head {
            return false;
        }
        // SAFETY: SPSC producer slot not visible to writer until Release store.
        unsafe { (*self.cmd_buf.get())[tail] = cmd };
        self.cmd_tail.store(next, Ordering::Release);
        wake_efd(self.to_writer_efd);
        true
    }

    fn pop_cmd(&self) -> Option<WriterCmd> {
        let tail = self.cmd_tail.load(Ordering::Acquire);
        let head = self.cmd_head.load(Ordering::Relaxed);
        if head == tail {
            return None;
        }
        // SAFETY: SPSC consumer slot written before `tail` Release store.
        let cmd = unsafe { (*self.cmd_buf.get())[head] };
        self.cmd_head.store((head + 1) & CMD_RING_MASK, Ordering::Release);
        Some(cmd)
    }

    /// Writer-side push to loop event ring. Spins/yields briefly if full (never
    /// allocates or blocks indefinitely).
    fn push_evt(&self, evt: WriterEvt) {
        loop {
            let head = self.evt_head.load(Ordering::Acquire);
            let tail = self.evt_tail.load(Ordering::Relaxed);
            let next = (tail + 1) & EVT_RING_MASK;
            if next != head {
                // SAFETY: SPSC producer slot not visible to loop until Release store.
                unsafe { (*self.evt_buf.get())[tail] = evt };
                self.evt_tail.store(next, Ordering::Release);
                wake_efd(self.to_loop_efd);
                return;
            }
            wake_efd(self.to_loop_efd);
            // SAFETY: raw sched_yield syscall (zero allocation).
            unsafe { libc::sched_yield() };
        }
    }

    fn pop_evt(&self) -> Option<WriterEvt> {
        let tail = self.evt_tail.load(Ordering::Acquire);
        let head = self.evt_head.load(Ordering::Relaxed);
        if head == tail {
            return None;
        }
        // SAFETY: SPSC consumer slot written before `tail` Release store.
        let evt = unsafe { (*self.evt_buf.get())[head] };
        self.evt_head.store((head + 1) & EVT_RING_MASK, Ordering::Release);
        Some(evt)
    }
}

/// Handle to the keeper's dedicated log-writer thread, owned by the keeper's
/// loop thread.
pub struct LogWriter {
    shared: Arc<SharedRings>,
    _to_writer: OwnedFd,
    to_loop: OwnedFd,
    handle: Option<JoinHandle<()>>,
    /// Loop-side occupancy map for container slots (so the loop can read atomic
    /// byte counters and allocate free slot indices without locking).
    slots: [Option<*const ContainerLogTarget>; MAX_CONTAINERS],
}

impl LogWriter {
    /// Spawns the dedicated 64 KiB-stack log-writer thread.
    pub fn spawn() -> io::Result<Self> {
        let to_writer = make_eventfd()?;
        let to_loop = make_eventfd()?;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        let shared = Arc::new(SharedRings {
            cmd_buf: UnsafeCell::new([WriterCmd::None; CMD_RING_CAP]),
            cmd_head: AtomicUsize::new(0),
            cmd_tail: AtomicUsize::new(0),
            evt_buf: UnsafeCell::new([WriterEvt::None; EVT_RING_CAP]),
            evt_head: AtomicUsize::new(0),
            evt_tail: AtomicUsize::new(0),
            to_writer_efd: to_writer.as_raw_fd(),
            to_loop_efd: to_loop.as_raw_fd(),
            out_buf: UnsafeCell::new([0u8; OUT_BUF_LEN]),
            read_tmp: UnsafeCell::new([0u8; 8192]),
            euid,
        });
        let bg = shared.clone();
        let handle = std::thread::Builder::new()
            .name("kiri-logwriter".into())
            .stack_size(64 * 1024)
            .spawn(move || writer_entry(bg))?;
        Ok(Self {
            shared,
            _to_writer: to_writer,
            to_loop,
            handle: Some(handle),
            slots: [None; MAX_CONTAINERS],
        })
    }

    /// Eventfd polled by the keeper loop for completions, frees, and ring space.
    pub fn notify_fd(&self) -> RawFd {
        self.to_loop.as_raw_fd()
    }

    /// Allocates a container log slot, prepares the C paths on the loop thread,
    /// and queues an asynchronous open on the writer thread.
    pub fn open_container_log(
        &mut self,
        root: &Path,
        root_dev: u64,
        root_ino: u64,
        rel: &str,
        call_id: u64,
    ) -> io::Result<usize> {
        let Some(slot) = self.slots.iter().position(|s| s.is_none()) else {
            return Err(io::Error::other("keeper log writer container table full"));
        };
        let boxed = ContainerLogTarget::new(root, root_dev, root_ino, rel)?;
        let ptr = Box::into_raw(boxed);
        if !self.shared.push_cmd(WriterCmd::Open { slot, ctr_ptr: ptr, call_id }) {
            // SAFETY: command was not queued; reclaim and drop on loop thread.
            unsafe { free_container_target(ptr) };
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "log writer command ring full"));
        }
        self.slots[slot] = Some(ptr as *const ContainerLogTarget);
        Ok(slot)
    }

    /// Allocates a 64 KiB stream ring on the loop thread and attaches it to
    /// container `ctr_slot` on the writer thread. Returns a raw pointer valid
    /// until `mark_eof()` is called (after which the writer returns it to be
    /// freed on the loop thread).
    pub fn attach_stream(&self, ctr_slot: usize, stream: Stream) -> io::Result<*const StreamSlot> {
        let boxed = StreamSlot::new(stream, ctr_slot);
        let ptr = Box::into_raw(boxed);
        if !self.shared.push_cmd(WriterCmd::AttachStream { stream_ptr: ptr }) {
            // SAFETY: command not queued; free immediately on loop thread.
            unsafe { drop(Box::from_raw(ptr)) };
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "log writer command ring full"));
        }
        Ok(ptr as *const StreamSlot)
    }

    /// Wakes the writer thread after pushing bytes or setting EOF on a `StreamSlot`.
    #[inline]
    pub fn wake_writer(&self) {
        wake_efd(self.shared.to_writer_efd);
    }

    /// Requests an asynchronous reopen for container `slot` (e.g. `ReopenLog`).
    pub fn reopen(&self, slot: usize, call_id: u64) -> io::Result<()> {
        if slot >= MAX_CONTAINERS || self.slots[slot].is_none() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no log slot for container"));
        }
        if !self.shared.push_cmd(WriterCmd::Reopen { slot, call_id }) {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "log writer command ring full"));
        }
        Ok(())
    }

    /// Retires container `slot` after its streams have been marked EOF. The
    /// writer will close its fd and return its target pointer once all its
    /// streams have drained.
    pub fn retire_container(&mut self, slot: usize) {
        if slot < MAX_CONTAINERS && self.slots[slot].is_some() {
            self.slots[slot] = None;
            let _ = self.shared.push_cmd(WriterCmd::RetireContainer { slot });
        }
    }

    /// Reads `(bytes_written, bytes_dropped)` for an active container slot.
    #[allow(dead_code)]
    pub fn counters(&self, slot: usize) -> (u64, u64) {
        if let Some(Some(ptr)) = self.slots.get(slot) {
            // SAFETY: slot pointer stays valid until `retire_container` + writer return.
            let target = unsafe { &**ptr };
            return (
                target.bytes_written.load(Ordering::Relaxed),
                target.bytes_dropped.load(Ordering::Relaxed),
            );
        }
        (0, 0)
    }

    /// Drains `to_loop_efd` and processes all pending completions and resource
    /// returns (closing old fds and freeing retired buffers ON THE LOOP THREAD).
    pub fn drain_events(&mut self, out: &mut Vec<LogCompletion>) {
        drain_efd(self.to_loop.as_raw_fd());
        while let Some(evt) = self.shared.pop_evt() {
            match evt {
                WriterEvt::None | WriterEvt::SpaceFreed => {}
                WriterEvt::OpenDone { slot, call_id, errno } => {
                    if errno != 0 && slot < MAX_CONTAINERS {
                        self.slots[slot] = None;
                    }
                    out.push(LogCompletion::Opened { slot, call_id, errno });
                }
                WriterEvt::ReopenDone { slot, call_id, errno } => {
                    out.push(LogCompletion::Reopened { slot, call_id, errno });
                }
                WriterEvt::CloseFd(fd) => {
                    if fd >= 0 {
                        // SAFETY: writer handed ownership of this old fd back to loop.
                        unsafe { libc::close(fd) };
                    }
                }
                WriterEvt::FreeStream(ptr) => {
                    // SAFETY: writer finished draining this stream and returned ownership.
                    unsafe { drop(Box::from_raw(ptr)) };
                }
                WriterEvt::FreeContainer(ptr) => {
                    // SAFETY: writer finished retiring this container target and returned ownership.
                    unsafe { free_container_target(ptr) };
                }
            }
        }
    }
}

impl Drop for LogWriter {
    fn drop(&mut self) {
        let _ = self.shared.push_cmd(WriterCmd::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let mut ignored = Vec::new();
        self.drain_events(&mut ignored);
    }
}

unsafe fn free_container_target(ptr: *mut ContainerLogTarget) {
    let boxed = unsafe { Box::from_raw(ptr) };
    if boxed.fd >= 0 {
        unsafe { libc::close(boxed.fd) };
    }
    if !boxed.root_c.is_null() {
        unsafe { drop(CString::from_raw(boxed.root_c)) };
    }
    if !boxed.rel_c.is_null() {
        unsafe { drop(CString::from_raw(boxed.rel_c)) };
    }
}

/// Entry point of the dedicated log-writer thread.
///
/// Blocks all signals, records its TID for allocator-trap tests, and executes
/// [`writer_loop`] which performs ZERO heap allocations, ZERO frees, and ZERO
/// mutex locks.
fn writer_entry(shared: Arc<SharedRings>) {
    // SAFETY: block every signal on this thread so only the keeper loop handles them.
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_BLOCK, &all, std::ptr::null_mut());
        let tid = libc::syscall(libc::SYS_gettid) as i32;
        WRITER_TID.store(tid, Ordering::Release);
    }
    writer_loop(&shared);
    // Clear TID before `Arc<SharedRings>` drops (in case this thread happens to
    // run last, though the loop owns the primary `Arc` and joins before drop).
    WRITER_TID.store(0, Ordering::Release);
}

/// Pure zero-allocation, zero-free, zero-lock writer loop.
fn writer_loop(shared: &SharedRings) {
    let mut containers: [Option<NonNull<ContainerLogTarget>>; MAX_CONTAINERS] = [None; MAX_CONTAINERS];
    let mut streams: [Option<NonNull<StreamSlot>>; MAX_STREAMS] = [None; MAX_STREAMS];
    let mut stream_count: usize = 0;

    // SAFETY: exclusively owned by the writer thread for its lifetime.
    let out_buf = unsafe { &mut *shared.out_buf.get() };
    let read_tmp = unsafe { &mut *shared.read_tmp.get() };
    let mut ts_buf = [0u8; RFC3339_UTC_LEN];
    let mut shutting_down = false;

    loop {
        let mut did_work = false;

        // 1. Process all pending commands from the keeper loop.
        while let Some(cmd) = shared.pop_cmd() {
            did_work = true;
            match cmd {
                WriterCmd::None => {}
                WriterCmd::Open { slot, ctr_ptr, call_id } => {
                    if slot < MAX_CONTAINERS
                        && let Some(mut ctr) = NonNull::new(ctr_ptr)
                    {
                        // SAFETY: loop transferred ownership of `ctr`.
                        let target = unsafe { ctr.as_mut() };
                        match open_beneath_root(target.root_c, target.root_dev, target.root_ino, target.rel_c, shared.euid) {
                            Ok(fd) => {
                                target.fd = fd;
                                containers[slot] = Some(ctr);
                                shared.push_evt(WriterEvt::OpenDone { slot, call_id, errno: 0 });
                            }
                            Err(errno) => {
                                shared.push_evt(WriterEvt::FreeContainer(ctr.as_ptr()));
                                shared.push_evt(WriterEvt::OpenDone { slot, call_id, errno });
                            }
                        }
                    }
                }
                WriterCmd::AttachStream { stream_ptr } => {
                    if let Some(stream) = NonNull::new(stream_ptr) {
                        if stream_count < MAX_STREAMS {
                            streams[stream_count] = Some(stream);
                            stream_count += 1;
                        } else {
                            shared.push_evt(WriterEvt::FreeStream(stream.as_ptr()));
                        }
                    }
                }
                WriterCmd::Reopen { slot, call_id } => {
                    if let Some(mut ctr) = containers.get(slot).copied().flatten() {
                        // SAFETY: writer owns `ctr`.
                        let target = unsafe { ctr.as_mut() };
                        match open_beneath_root(target.root_c, target.root_dev, target.root_ino, target.rel_c, shared.euid) {
                            Ok(new_fd) => {
                                let old_fd = target.fd;
                                target.fd = new_fd;
                                if old_fd >= 0 {
                                    shared.push_evt(WriterEvt::CloseFd(old_fd));
                                }
                                shared.push_evt(WriterEvt::ReopenDone { slot, call_id, errno: 0 });
                            }
                            Err(errno) => {
                                shared.push_evt(WriterEvt::ReopenDone { slot, call_id, errno });
                            }
                        }
                    } else {
                        shared.push_evt(WriterEvt::ReopenDone { slot, call_id, errno: libc::ENOENT });
                    }
                }
                WriterCmd::RetireContainer { slot } => {
                    if let Some(mut ctr) = containers.get(slot).copied().flatten() {
                        // SAFETY: writer owns `ctr`.
                        unsafe { ctr.as_mut().retired = true };
                    }
                }
                WriterCmd::Shutdown => {
                    shutting_down = true;
                }
            }
        }

        // 2. Drain active stream rings and write formatted CRI lines.
        let mut i = 0;
        let mut freed_any_space = false;
        while i < stream_count {
            let Some(sptr) = streams[i] else {
                stream_count -= 1;
                streams[i] = streams[stream_count];
                streams[stream_count] = None;
                continue;
            };
            // SAFETY: writer owns reading/pending access to `sptr`.
            let slot = unsafe { sptr.as_ref() };
            let was_full = slot.free_space() < 4096;
            let mut drained_any = false;
            loop {
                let n = slot.pop_into(read_tmp);
                if n == 0 {
                    break;
                }
                did_work = true;
                drained_any = true;
                let ts = now_rfc3339_raw(&mut ts_buf);
                let target_ptr = containers.get(slot.ctr_slot).copied().flatten();
                // SAFETY: `pending` is owned exclusively by the writer thread.
                let pending = unsafe { &mut *slot.pending.get() };
                pending.encode_chunk(slot.stream, &read_tmp[..n], false, ts, out_buf, |bytes| {
                    write_log_bytes(target_ptr, bytes);
                });
            }
            if drained_any && was_full {
                freed_any_space = true;
            }

            let done = (slot.eof.load(Ordering::Acquire) || shutting_down) && !slot.has_data();
            if done {
                did_work = true;
                let ts = now_rfc3339_raw(&mut ts_buf);
                let target_ptr = containers.get(slot.ctr_slot).copied().flatten();
                // SAFETY: `pending` is owned exclusively by the writer thread.
                let pending = unsafe { &mut *slot.pending.get() };
                pending.encode_chunk(slot.stream, &[], true, ts, out_buf, |bytes| {
                    write_log_bytes(target_ptr, bytes);
                });
                // Remove stream from fixed active array (swap_remove) and return to loop to free.
                stream_count -= 1;
                streams[i] = streams[stream_count];
                streams[stream_count] = None;
                shared.push_evt(WriterEvt::FreeStream(sptr.as_ptr()));
            } else {
                i += 1;
            }
        }
        if freed_any_space {
            shared.push_evt(WriterEvt::SpaceFreed);
        }

        // 3. Return any retired containers whose streams have all finished.
        for slot in 0..MAX_CONTAINERS {
            let Some(mut ctr) = containers[slot] else {
                continue;
            };
            // SAFETY: writer owns `ctr`.
            let retired = unsafe { ctr.as_ref().retired } || shutting_down;
            if !retired {
                continue;
            }
            let mut still_used = false;
            for j in 0..stream_count {
                if let Some(sptr) = streams[j]
                    && unsafe { sptr.as_ref().ctr_slot } == slot
                {
                    still_used = true;
                    break;
                }
            }
            if !still_used {
                containers[slot] = None;
                // SAFETY: writer owns `ctr`.
                let fd = unsafe {
                    let t = ctr.as_mut();
                    let f = t.fd;
                    t.fd = -1;
                    f
                };
                if fd >= 0 {
                    shared.push_evt(WriterEvt::CloseFd(fd));
                }
                shared.push_evt(WriterEvt::FreeContainer(ctr.as_ptr()));
            }
        }

        if shutting_down && stream_count == 0 {
            break;
        }

        if !did_work {
            // Wait on `to_writer_efd` with raw poll(2) (zero allocation).
            let mut pfd = libc::pollfd { fd: shared.to_writer_efd, events: libc::POLLIN, revents: 0 };
            // SAFETY: single valid pollfd.
            let r = unsafe { libc::poll(&mut pfd, 1, -1) };
            if r > 0 {
                drain_efd(shared.to_writer_efd);
            }
        }
    }
}

fn write_log_bytes(target_ptr: Option<NonNull<ContainerLogTarget>>, data: &[u8]) {
    let Some(target_ptr) = target_ptr else {
        return;
    };
    if data.is_empty() {
        return;
    }
    // SAFETY: writer owns `target_ptr` while active.
    let target = unsafe { target_ptr.as_ref() };
    if target.fd < 0 {
        target.bytes_dropped.fetch_add(data.len() as u64, Ordering::Relaxed);
        return;
    }
    let mut off = 0usize;
    while off < data.len() {
        // SAFETY: valid slice and open log file descriptor.
        let n = unsafe { libc::write(target.fd, data[off..].as_ptr().cast(), data.len() - off) };
        if n > 0 {
            off += n as usize;
        } else if n < 0 {
            // SAFETY: raw errno read (no allocation).
            let err = unsafe { *libc::__errno_location() };
            if err == libc::EINTR {
                continue;
            }
            // Disk full / EIO: drop remainder and count it so the container keeps running (K4).
            let rem = (data.len() - off) as u64;
            target.bytes_written.fetch_add(off as u64, Ordering::Relaxed);
            target.bytes_dropped.fetch_add(rem, Ordering::Relaxed);
            return;
        } else {
            let rem = (data.len() - off) as u64;
            target.bytes_written.fetch_add(off as u64, Ordering::Relaxed);
            target.bytes_dropped.fetch_add(rem, Ordering::Relaxed);
            return;
        }
    }
    target.bytes_written.fetch_add(data.len() as u64, Ordering::Relaxed);
}

/// Zero-allocation realtime timestamp formatter using `clock_gettime(CLOCK_REALTIME)`.
fn now_rfc3339_raw(buf: &mut [u8; RFC3339_UTC_LEN]) -> &[u8] {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid timespec pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    format_rfc3339_utc(ts.tv_sec as i64, ts.tv_nsec.max(0) as u32, buf)
}

/// Opens `rel_c` beneath `root_c` on the writer thread with ZERO allocations:
/// 1. Opens `root_c` with `O_PATH | O_DIRECTORY | O_CLOEXEC`.
/// 2. Checks `fstat` `(dev, ino)` matches `(root_dev, root_ino)` and `uid == euid`.
/// 3. Opens `rel_c` via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with
///    `O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC`, mode `0640`.
fn open_beneath_root(
    root_c: *const libc::c_char,
    root_dev: u64,
    root_ino: u64,
    rel_c: *const libc::c_char,
    euid: u32,
) -> Result<RawFd, i32> {
    if root_c.is_null() || rel_c.is_null() {
        return Err(libc::EINVAL);
    }
    // SAFETY: valid NUL-terminated C string.
    let root_fd = unsafe { libc::open(root_c, libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if root_fd < 0 {
        return Err(unsafe { *libc::__errno_location() });
    }
    // SAFETY: `st` is initialized by `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let st_ok = unsafe { libc::fstat(root_fd, &mut st) } == 0;
    if !st_ok {
        let err = unsafe { *libc::__errno_location() };
        unsafe { libc::close(root_fd) };
        return Err(err);
    }
    if st.st_dev as u64 != root_dev || st.st_ino as u64 != root_ino || st.st_uid != euid {
        unsafe { libc::close(root_fd) };
        return Err(libc::EACCES);
    }
    let how = OpenHow {
        flags: (libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY) as u64,
        mode: 0o640,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: Linux 5.6+ `openat2` syscall with valid `OpenHow` struct and C path.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            rel_c,
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        ) as RawFd
    };
    let err = if fd < 0 { unsafe { *libc::__errno_location() } } else { 0 };
    unsafe { libc::close(root_fd) };
    if fd < 0 {
        return Err(err);
    }
    // Reject FIFOs, devices, sockets, and directories so a planted FIFO at the
    // log path cannot stall the pod's single logwriter thread (H9).
    let mut fst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut fst) } != 0 {
        let e = unsafe { *libc::__errno_location() };
        unsafe { libc::close(fd) };
        return Err(e);
    }
    if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
        unsafe { libc::close(fd) };
        return Err(libc::EACCES);
    }
    // Clear O_NONBLOCK now that we confirmed a regular file.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl >= 0 {
        unsafe { libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK) };
    }
    Ok(fd)
}

fn make_eventfd() -> io::Result<OwnedFd> {
    // SAFETY: creating an eventfd with non-blocking and close-on-exec flags.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh open descriptor owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[inline]
fn wake_efd(fd: RawFd) {
    let one: u64 = 1;
    // SAFETY: writing 8-byte counter increment to non-blocking eventfd.
    unsafe { libc::write(fd, (&one as *const u64).cast(), 8) };
}

#[inline]
fn drain_efd(fd: RawFd) {
    let mut val: u64 = 0;
    // SAFETY: draining 8-byte counter from non-blocking eventfd.
    unsafe { libc::read(fd, (&mut val as *mut u64).cast(), 8) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};

    fn wait_completion(lw: &mut LogWriter, timeout: Duration) -> LogCompletion {
        let mut evts = Vec::new();
        let deadline = Instant::now() + timeout;
        loop {
            lw.drain_events(&mut evts);
            if let Some(e) = evts.first().copied() {
                return e;
            }
            assert!(Instant::now() < deadline, "timed out waiting for log writer completion");
            let mut pfd = libc::pollfd { fd: lw.notify_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: single valid pollfd.
            unsafe { libc::poll(&mut pfd, 1, 20) };
        }
    }

    #[test]
    fn opens_writes_reopens_refuses_symlinks_and_handles_100_containers() {
        let dir = std::env::temp_dir().join(format!("kiri-lw-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pod1")).unwrap();
        let root_md = std::fs::metadata(&dir).unwrap();
        let (dev, ino) = (root_md.dev(), root_md.ino());

        let mut lw = LogWriter::spawn().unwrap();

        // 1. Planted symlink beneath log root is refused by openat2(RESOLVE_NO_SYMLINKS).
        std::os::unix::fs::symlink("/tmp/evil-log-target", dir.join("pod1/sym.log")).unwrap();
        let bad_slot = lw.open_container_log(&dir, dev, ino, "pod1/sym.log", 1).unwrap();
        match wait_completion(&mut lw, Duration::from_secs(2)) {
            LogCompletion::Opened { slot, call_id, errno } => {
                assert_eq!((slot, call_id), (bad_slot, 1));
                assert_ne!(errno, 0, "symlink under log root must be refused");
            }
            other => panic!("expected Opened error, got {other:?}"),
        }

        // 2. Wrong (dev, ino) is refused with EACCES.
        let wrong_slot = lw.open_container_log(&dir, dev, ino.wrapping_add(1), "pod1/a.log", 2).unwrap();
        match wait_completion(&mut lw, Duration::from_secs(2)) {
            LogCompletion::Opened { slot, call_id, errno } => {
                assert_eq!((slot, call_id), (wrong_slot, 2));
                assert_eq!(errno, libc::EACCES);
            }
            other => panic!("expected EACCES, got {other:?}"),
        }

        // 3. Normal open, write, rotate + reopen, write again!
        let slot = lw.open_container_log(&dir, dev, ino, "pod1/0.log", 3).unwrap();
        assert_eq!(wait_completion(&mut lw, Duration::from_secs(2)), LogCompletion::Opened { slot, call_id: 3, errno: 0 });
        let stream_ptr = lw.attach_stream(slot, Stream::Stdout).unwrap();
        // SAFETY: `stream_ptr` valid until `mark_eof()`.
        let sref = unsafe { &*stream_ptr };
        assert_eq!(sref.push(b"hello first\n"), 12);
        lw.wake_writer();

        let log_path = dir.join("pod1/0.log");
        let rotated_path = dir.join("pod1/0.log.1");
        let dl = Instant::now() + Duration::from_secs(2);
        while std::fs::read_to_string(&log_path).unwrap_or_default().is_empty() && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(std::fs::read_to_string(&log_path).unwrap().contains("stdout F hello first\n"));

        // Rotate and reopen.
        std::fs::rename(&log_path, &rotated_path).unwrap();
        lw.reopen(slot, 4).unwrap();
        assert_eq!(wait_completion(&mut lw, Duration::from_secs(2)), LogCompletion::Reopened { slot, call_id: 4, errno: 0 });
        assert_eq!(sref.push(b"hello rotated\n"), 14);
        sref.mark_eof();
        lw.wake_writer();
        lw.retire_container(slot);

        let dl = Instant::now() + Duration::from_secs(2);
        while std::fs::read_to_string(&log_path).unwrap_or_default().is_empty() && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(std::fs::read_to_string(&log_path).unwrap().contains("stdout F hello rotated\n"));
        assert!(std::fs::read_to_string(&rotated_path).unwrap().contains("stdout F hello first\n"));

        // 4. Stress: 100 containers opened, written, reopened, retired cleanly.
        for i in 0..100u64 {
            let rel = format!("pod1/c{i}.log");
            let s = lw.open_container_log(&dir, dev, ino, &rel, 100 + i).unwrap();
            assert_eq!(
                wait_completion(&mut lw, Duration::from_secs(2)),
                LogCompletion::Opened { slot: s, call_id: 100 + i, errno: 0 }
            );
            let sp = lw.attach_stream(s, Stream::Stdout).unwrap();
            // SAFETY: valid until mark_eof.
            let sr = unsafe { &*sp };
            let msg = format!("ctr-{i}\n");
            sr.push(msg.as_bytes());
            lw.wake_writer();
            lw.reopen(s, 300 + i).unwrap();
            assert_eq!(
                wait_completion(&mut lw, Duration::from_secs(2)),
                LogCompletion::Reopened { slot: s, call_id: 300 + i, errno: 0 }
            );
            sr.mark_eof();
            lw.wake_writer();
            lw.retire_container(s);
            let mut evts = Vec::new();
            lw.drain_events(&mut evts);
        }

        drop(lw);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_beneath_root_rejects_fifo_without_blocking() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir = std::env::temp_dir().join(format!("kiri-logwriter-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pod1")).unwrap();
        let fifo = dir.join("pod1/0.log");
        let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: mkfifo on a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let root_md = std::fs::metadata(&dir).unwrap();
        let target = ContainerLogTarget::new(&dir, root_md.dev(), root_md.ino(), "pod1/0.log").unwrap();
        // Without a reader: O_WRONLY|O_NONBLOCK returns ENXIO immediately instead of blocking.
        let err = open_beneath_root(
            target.root_c,
            target.root_dev,
            target.root_ino,
            target.rel_c,
            unsafe { libc::geteuid() },
        )
        .unwrap_err();
        assert_eq!(err, libc::ENXIO, "readerless FIFO must return ENXIO immediately, got {err}");
        // With an open reader: openat2 succeeds non-blocking and S_ISREG check rejects with EPERM.
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        let err2 = open_beneath_root(
            target.root_c,
            target.root_dev,
            target.root_ino,
            target.rel_c,
            unsafe { libc::geteuid() },
        )
        .unwrap_err();
        assert_eq!(err2, libc::EACCES, "FIFO with reader must be rejected with EACCES, got {err2}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Where a CRI container's output goes: its log file in the CRI format
//! (`<RFC3339Nano> stdout|stderr F|P <text>`, lines split at 16 KiB), and
//! any attach streams. Also ExecSync's capture, and a streaming exec's
//! channel (DESIGN.md 8.3).

use std::io;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiri_proto::Stream;

use crate::daemon::containerd::taskio::{Endpoint, Opener, Sink};

/// containerd's maximum log line: longer lines are split, `P` then `F`.
pub const MAX_LINE: usize = kiri_proto::crilog::MAX_LINE;
/// ExecSync's output cap: both streams together, so the response fits
/// in a gRPC message (16 MiB); DESIGN.md 9.5 says 16 MiB a stream.
pub const MAX_CAPTURE: usize = (16 << 20) - (64 << 10);
/// Attach and exec streams: chunks queued for a slow reader.
const QUEUE: usize = 64;
/// How long an attacher's full queue may hold up the output before it is cut.
const ATTACH_GRACE: Duration = Duration::from_millis(250);

fn now_rfc3339() -> String {
    crate::daemon::time::rfc3339(std::time::SystemTime::now())
}

/// The CRI lines for `data`, given what is pending of a line not ended
/// yet. `end`: the stream ended, the rest is a line. Uses the shared
/// zero-allocation encoder in [`kiri_proto::crilog`] (Piece 3l-1).
fn encode(stream: Stream, pending: &mut kiri_proto::crilog::PendingLine, data: &[u8], end: bool, ts: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut scratch = vec![0u8; kiri_proto::crilog::MAX_FORMATTED_LINE];
    pending.encode_chunk(stream, data, end, ts.as_bytes(), &mut scratch, |chunk| {
        out.extend_from_slice(chunk);
    });
    out
}

/// One attach stream's wants and its queue.
struct Attacher {
    id: u64,
    tx: SyncSender<(Stream, Vec<u8>)>,
    stdout: bool,
    stderr: bool,
}

#[derive(Default)]
struct LogState {
    file: Option<Endpoint>,
    pending: [kiri_proto::crilog::PendingLine; 2],
    ended: usize,
    next: u64,
    attachers: Vec<Attacher>,
}

/// A container's output: its log file and its attach streams.
pub struct CriLog {
    path: String,
    opener: Option<Opener>,
    /// Streams that end before the output is done: 1 with a terminal.
    streams: usize,
    st: Mutex<LogState>,
}

impl CriLog {
    /// Opens `path` (empty: no log file) in the client's file system.
    #[allow(clippy::result_large_err)]
    pub fn open(path: &str, opener: Option<Opener>, tty: bool) -> Result<Arc<CriLog>, tonic::Status> {
        let file = match (&opener, path.is_empty()) {
            (Some(o), false) => Some(open_log(o, path)?),
            _ => None,
        };
        Ok(Arc::new(CriLog { path: path.to_owned(), opener, streams: if tty { 1 } else { 2 }, st: Mutex::new(LogState { file, ..Default::default() }) }))
    }

    /// Creates an attach-only [`CriLog`] without opening a file on the daemon
    /// (used in Linux node mode where the pod keeper writes CRI logs directly;
    /// Piece 3l-1).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn attach_only(tty: bool) -> Arc<CriLog> {
        Arc::new(CriLog {
            path: String::new(),
            opener: None,
            streams: if tty { 1 } else { 2 },
            st: Mutex::new(LogState::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LogState> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// ReopenContainerLog: a new file at the same path (after the kubelet
    /// rotated the old one away).
    #[allow(clippy::result_large_err)]
    pub fn reopen(&self) -> Result<(), tonic::Status> {
        let Some(o) = &self.opener else { return Err(tonic::Status::failed_precondition("the container has no log")) };
        if self.path.is_empty() {
            return Err(tonic::Status::failed_precondition("the container has no log"));
        }
        let f = open_log(o, &self.path)?;
        self.lock().file = Some(f);
        Ok(())
    }

    /// A new attach stream; None once the output has ended.
    pub fn attach(&self, stdout: bool, stderr: bool) -> Option<Receiver<(Stream, Vec<u8>)>> {
        let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
        let mut st = self.lock();
        if st.ended >= self.streams {
            return None;
        }
        if st.attachers.len() >= 16 {
            return None;
        }
        st.next += 1;
        let id = st.next;
        st.attachers.push(Attacher { id, tx, stdout, stderr });
        Some(rx)
    }
}

#[allow(clippy::result_large_err)]
fn open_log(o: &Opener, path: &str) -> Result<Endpoint, tonic::Status> {
    let p = std::path::Path::new(path);
    if !p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(tonic::Status::invalid_argument(format!("invalid log path {path:?}")));
    }
    // The kubelet makes the pod's log directory; crictl's users often do
    // not: made as the client, in its own file system.
    if matches!(o.peer.kind, crate::daemon::peer::Kind::HostOtherKernel | crate::daemon::peer::Kind::HostSameKernel)
        && let Some(dir) = p.parent()
    {
        if let Ok(md) = std::fs::symlink_metadata(dir)
            && (md.file_type().is_symlink() || !md.is_dir())
        {
            return Err(tonic::Status::permission_denied(format!("log directory {} is not a real directory", dir.display())));
        }
        let _ = crate::daemon::containerd::taskio::as_peer(&o.peer, || std::fs::create_dir_all(dir));
    }
    o.log(path)
}

/// Sends `item` to `tx`, waiting while its queue is full; false once the
/// reader is gone or `give_up`.
fn send<T>(tx: &SyncSender<T>, mut item: T, give_up: &dyn Fn() -> bool) -> bool {
    loop {
        match tx.try_send(item) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(back)) => {
                if give_up() {
                    return false;
                }
                item = back;
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

impl Sink for CriLog {
    fn write(&self, stream: Stream, data: &[u8], give_up: &dyn Fn() -> bool) -> io::Result<()> {
        let (lines, senders) = {
            let mut st = self.lock();
            let i = (stream == Stream::Stderr) as usize;
            let lines = if st.file.is_some() { encode(stream, &mut st.pending[i], data, false, &now_rfc3339()) } else { Vec::new() };
            let senders: Vec<(u64, SyncSender<_>)> = st.attachers.iter().filter(|a| if stream == Stream::Stderr { a.stderr } else { a.stdout }).map(|a| (a.id, a.tx.clone())).collect();
            (lines, senders)
        };
        if !lines.is_empty() {
            let st = self.lock();
            if let Some(f) = &st.file {
                // A log that cannot be written (disk full, removed) loses
                // lines; the container goes on, as containerd's does.
                let _ = f.write_all(&lines);
            }
        }
        // The log does not wait on an attacher for long: one whose queue
        // stays full for ATTACH_GRACE is cut, as a slow event subscriber
        // is, so a client that stops reading cannot stop the container's
        // log (or its output, which queues behind this).
        let mut gone = Vec::new();
        for (id, tx) in senders {
            let since = std::time::Instant::now();
            if !send(&tx, (stream, data.to_vec()), &|| give_up() || since.elapsed() > ATTACH_GRACE) {
                gone.push(id);
            }
        }
        if !gone.is_empty() {
            let mut st = self.lock();
            st.attachers.retain(|a| !gone.contains(&a.id));
        }
        Ok(())
    }

    fn end(&self, stream: Stream) {
        let mut st = self.lock();
        let i = (stream == Stream::Stderr) as usize;
        if !st.pending[i].is_empty() {
            let lines = encode(stream, &mut st.pending[i], &[], true, &now_rfc3339());
            if let Some(f) = &st.file {
                let _ = f.write_all(&lines);
            }
        }
        st.ended += 1;
        if st.ended >= self.streams {
            // Every attach stream sees the end.
            st.attachers.clear();
        }
    }
}

/// ExecSync's output: kept, up to [`MAX_CAPTURE`] in all.
#[derive(Default)]
pub struct Capture {
    pub out: Mutex<(Vec<u8>, Vec<u8>)>,
    pub truncated: std::sync::atomic::AtomicBool,
}

impl Sink for Capture {
    fn write(&self, stream: Stream, data: &[u8], _: &dyn Fn() -> bool) -> io::Result<()> {
        let mut o = self.out.lock().unwrap_or_else(|e| e.into_inner());
        let room = MAX_CAPTURE.saturating_sub(o.0.len() + o.1.len());
        let buf = if stream == Stream::Stderr { &mut o.1 } else { &mut o.0 };
        buf.extend_from_slice(&data[..data.len().min(room)]);
        if data.len() > room {
            self.truncated.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        // Past the cap the output is read and dropped, so the process is
        // never blocked on it.
        Ok(())
    }

    fn end(&self, _: Stream) {}
}

/// A streaming exec's output, to its connection.
pub struct Chan(pub SyncSender<(Stream, Vec<u8>)>);

impl Chan {
    pub fn new() -> (Arc<Chan>, Receiver<(Stream, Vec<u8>)>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
        (Arc::new(Chan(tx)), rx)
    }
}

impl Sink for Chan {
    fn write(&self, stream: Stream, data: &[u8], give_up: &dyn Fn() -> bool) -> io::Result<()> {
        if send(&self.0, (stream, data.to_vec()), give_up) { Ok(()) } else { Err(io::Error::from(io::ErrorKind::BrokenPipe)) }
    }

    fn end(&self, _: Stream) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(chunks: &[&[u8]]) -> String {
        let mut p = kiri_proto::crilog::PendingLine::new();
        let mut out = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            out.extend(encode(Stream::Stdout, &mut p, c, i + 1 == chunks.len(), "T"));
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn lines_are_full_and_joined_across_chunks() {
        assert_eq!(enc(&[b"a\nb", b"c\n"]), "T stdout F a\nT stdout F bc\n");
        assert_eq!(enc(&[b"no newline"]), "T stdout P no newline\n");
        assert_eq!(enc(&[b"crlf\r\n"]), "T stdout F crlf\n");
        assert_eq!(enc(&[b"\n"]), "T stdout F \n");
    }

    #[test]
    fn long_lines_split_at_16k() {
        let long = vec![b'x'; MAX_LINE * 2 + 5];
        let mut data = long.clone();
        data.push(b'\n');
        let s = enc(&[&data]);
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("T stdout P ") && lines[0].len() == 11 + MAX_LINE);
        assert!(lines[1].starts_with("T stdout P "));
        assert_eq!(lines[2], "T stdout F xxxxx");
    }

    #[test]
    fn capture_caps_both_streams() {
        let c = Capture::default();
        let big = vec![b'a'; MAX_CAPTURE - 3];
        c.write(Stream::Stdout, &big, &|| false).unwrap();
        c.write(Stream::Stderr, b"err", &|| false).unwrap();
        c.write(Stream::Stdout, b"more", &|| false).unwrap();
        let o = c.out.lock().unwrap();
        assert_eq!((o.0.len(), o.1.as_slice()), (MAX_CAPTURE - 3, &b"err"[..]));
        assert!(c.truncated.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn a_stalled_attacher_does_not_hold_up_the_output() {
        let log = CriLog::open("", None, false).unwrap();
        let _stalled = log.attach(true, true).unwrap();
        let reader = log.attach(true, true).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let l2 = log.clone();
        std::thread::spawn(move || {
            for _ in 0..QUEUE * 4 {
                l2.write(Stream::Stdout, b"line\n", &|| false).unwrap();
            }
            let _ = done_tx.send(());
        });
        let mut got = 0;
        while reader.recv_timeout(Duration::from_secs(5)).is_ok() {
            got += 1;
            if got == QUEUE * 4 {
                break;
            }
        }
        assert!(done_rx.recv_timeout(Duration::from_secs(5)).is_ok(), "the writer waited on an attacher that does not read");
        assert_eq!(got, QUEUE * 4);
        assert_eq!(log.lock().attachers.len(), 1, "the stalled attacher is cut");
    }
}

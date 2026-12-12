//! Non-blocking framed outbox with a byte budget for daemon/controller and
//! reader links.
//!
//! Control replies and exit reports are always queued (`push_urgent`) so no
//! exit or reply is ever dropped. Container output (`push_output`) is accepted
//! only while the buffered bytes fit inside the budget, letting the event loop
//! pause pipe reads and apply back-pressure without ever stalling on a slow or
//! stopped peer.

use std::collections::VecDeque;
use std::io;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

/// Default outbox budget for the daemon / controller link (256 KiB).
pub const CONTROLLER_BUDGET: usize = 256 * 1024;

/// Default outbox budget for a keeper reader connection (64 KiB).
#[allow(dead_code)]
pub const READER_BUDGET: usize = 64 * 1024;

/// Fixed wire overhead of a `Msg::Output` frame excluding `id.len()` and
/// `data.len()`: 6-byte header + 4-byte id length + 1-byte stream + 4-byte
/// payload length.
pub const OUTPUT_FRAME_OVERHEAD: usize = kiri_proto::HEADER + 9;

/// Non-blocking write queue for whole protocol frames.
pub struct Outbox {
    buf: VecDeque<u8>,
    budget: usize,
    full_since: Option<Instant>,
}

impl Outbox {
    pub fn new(budget: usize) -> Self {
        Self { buf: VecDeque::new(), budget, full_since: None }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[allow(dead_code)]
    pub fn budget(&self) -> usize {
        self.budget
    }

    /// How long the outbox has stayed at or above its budget without draining
    /// below it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn full_for(&self) -> Option<Duration> {
        self.full_since.map(|t| t.elapsed())
    }

    /// Maximum payload bytes of a `Msg::Output` frame with `overhead` header
    /// bytes that can be queued right now without exceeding the budget.
    pub fn output_room(&self, overhead: usize) -> usize {
        self.budget.saturating_sub(self.buf.len()).saturating_sub(overhead)
    }

    /// Whether at least one byte of container output with `overhead` header
    /// bytes can be queued within the budget.
    pub fn can_queue_output(&self, overhead: usize) -> bool {
        self.output_room(overhead) > 0
    }

    /// Queues a whole output frame if it fits within the budget. Returns
    /// `false` without mutating the queue when full.
    pub fn push_output(&mut self, frame: &[u8]) -> bool {
        if self.buf.len().saturating_add(frame.len()) > self.budget {
            self.note_full();
            return false;
        }
        self.buf.extend(frame);
        if self.buf.len() >= self.budget {
            self.note_full();
        }
        true
    }

    /// Always queues a whole urgent frame (exits, replies, control events),
    /// even when the output budget is full.
    pub fn push_urgent(&mut self, frame: &[u8]) {
        self.buf.extend(frame);
        if self.buf.len() >= self.budget {
            self.note_full();
        }
    }

    /// Attempts a non-blocking flush of buffered bytes to `fd`. Returns
    /// `Ok(true)` if the queue is now empty, `Ok(false)` if more bytes remain
    /// (caller should poll `fd` for `POLLOUT`), or `Err` on a fatal write error.
    pub fn flush(&mut self, fd: RawFd) -> io::Result<bool> {
        while !self.buf.is_empty() {
            let (front, _) = self.buf.as_slices();
            match write_nonblocking(fd, front)? {
                Some(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "peer closed")),
                Some(n) => {
                    self.buf.drain(..n);
                }
                None => break,
            }
        }
        if self.buf.len() < self.budget {
            self.full_since = None;
        }
        Ok(self.buf.is_empty())
    }

    /// Queues an urgent frame and flushes what the socket will accept now.
    pub fn send_urgent(&mut self, fd: RawFd, frame: &[u8]) -> io::Result<()> {
        self.push_urgent(frame);
        self.flush(fd)?;
        Ok(())
    }

    /// Queues an output frame if within budget and flushes what the socket will
    /// accept now. Returns `Ok(false)` if the budget was full.
    pub fn send_output(&mut self, fd: RawFd, frame: &[u8]) -> io::Result<bool> {
        if !self.push_output(frame) {
            return Ok(false);
        }
        self.flush(fd)?;
        Ok(true)
    }

    fn note_full(&mut self) {
        self.full_since.get_or_insert_with(Instant::now);
    }
}

/// Writes up to `data.len()` bytes without blocking the caller or altering the
/// descriptor's `O_NONBLOCK` flag on sockets. Returns `Ok(None)` on `EAGAIN`.
fn write_nonblocking(fd: RawFd, data: &[u8]) -> io::Result<Option<usize>> {
    loop {
        // SAFETY: `data` is a valid readable slice and `fd` is an open descriptor.
        let n = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => return Ok(None),
            // Pipes in unit tests are not sockets: fall back to `write`.
            Some(libc::ENOTSOCK) => {
                // SAFETY: `data` is a valid readable slice and `fd` is an open descriptor.
                let w = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
                if w >= 0 {
                    return Ok(Some(w as usize));
                }
                let werr = io::Error::last_os_error();
                match werr.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => return Ok(None),
                    _ => return Err(werr),
                }
            }
            _ => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_proto::{Exited, Msg, Stream};
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn output_frame_overhead_matches_kiri_proto() {
        for (id, payload) in [("c1", b"".as_slice()), (&"a".repeat(64), b"hello world".as_slice()), ("exec-9", &[b'z'; 4096])] {
            let mut out = Vec::new();
            Msg::Output { id, stream: Stream::Stdout, data: payload }.encode(&mut out);
            assert_eq!(out.len(), OUTPUT_FRAME_OVERHEAD + id.len() + payload.len());
        }
    }

    /// Under a 10 MiB burst into a stalled peer, the outbox strictly holds its
    /// byte budget for output while still queuing exits and delivering intact
    /// frames once the peer resumes reading.
    #[test]
    fn outbox_holds_its_budget_under_a_10_mb_burst() {
        let (mut host, conn) = UnixStream::pair().unwrap();
        let conn_fd = conn.as_raw_fd();
        // Fill the kernel socket send buffer first so every outbox flush hits EAGAIN.
        let mut pad_bytes = 0usize;
        let pad = [0u8; 4096];
        loop {
            match write_nonblocking(conn_fd, &pad).unwrap() {
                Some(n) => pad_bytes += n,
                None => break,
            }
        }
        assert!(pad_bytes > 0);

        let mut outbox = Outbox::new(CONTROLLER_BUDGET);
        let chunk = [b'x'; 4096];
        let mut frame = Vec::new();
        Msg::Output { id: "burst-ctr", stream: Stream::Stdout, data: &chunk }.encode(&mut frame);

        let mut queued_outputs = 0usize;
        let mut rejected_outputs = 0usize;
        let total_frames = (10 * 1024 * 1024) / chunk.len();
        for _ in 0..total_frames {
            if outbox.send_output(conn_fd, &frame).unwrap() {
                queued_outputs += 1;
            } else {
                rejected_outputs += 1;
            }
            assert!(
                outbox.len() <= CONTROLLER_BUDGET,
                "outbox exceeded budget: {} > {}",
                outbox.len(),
                CONTROLLER_BUDGET
            );
        }
        assert!(queued_outputs > 0, "must queue frames up to budget");
        assert!(rejected_outputs > 0, "must refuse frames once budget is full");
        assert!(outbox.full_for().is_some(), "full_since must be recorded");
        assert!(!outbox.can_queue_output(OUTPUT_FRAME_OVERHEAD + "burst-ctr".len()) || outbox.output_room(OUTPUT_FRAME_OVERHEAD + "burst-ctr".len()) < chunk.len());

        // Urgent exit is still queued even when output budget is full.
        let mut exit_frame = Vec::new();
        Msg::Exited(Exited { id: "burst-ctr", code: 42, setup_ns: 1, run_ns: 2, oom_killed: false }).encode(&mut exit_frame);
        outbox.send_urgent(conn_fd, &exit_frame).unwrap();

        // Peer resumes reading: drain padding, then decode every frame intact.
        let reader = std::thread::spawn(move || {
            let mut skip = vec![0u8; pad_bytes];
            host.read_exact(&mut skip).unwrap();
            let mut outputs = 0usize;
            let mut exit_code = None;
            let mut hdr = [0u8; 4];
            let mut buf = Vec::new();
            loop {
                match host.read_exact(&mut hdr) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => panic!("read header: {e}"),
                }
                let len = kiri_proto::frame_len(&hdr).unwrap();
                buf.resize(len, 0);
                buf[..4].copy_from_slice(&hdr);
                host.read_exact(&mut buf[4..]).unwrap();
                match kiri_proto::decode(&buf).unwrap() {
                    Msg::Output { id: "burst-ctr", data, .. } => {
                        assert_eq!(data.len(), chunk.len());
                        outputs += 1;
                    }
                    Msg::Exited(e) if e.id == "burst-ctr" => exit_code = Some(e.code),
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            (outputs, exit_code)
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !outbox.flush(conn_fd).unwrap() {
            assert!(Instant::now() < deadline, "outbox did not drain");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(outbox.is_empty());
        assert!(outbox.full_for().is_none());
        drop(conn);

        let (seen_outputs, exit_code) = reader.join().unwrap();
        assert_eq!(seen_outputs, queued_outputs, "every queued output frame arrived intact");
        assert_eq!(exit_code, Some(42), "queued exit arrived after output");
    }

    #[test]
    fn outbox_reports_error_when_peer_closes() {
        let (host, conn) = UnixStream::pair().unwrap();
        drop(host);
        let mut outbox = Outbox::new(CONTROLLER_BUDGET);
        let mut frame = Vec::new();
        Msg::Ack.encode(&mut frame);
        assert!(outbox.send_urgent(conn.as_raw_fd(), &frame).is_err());
    }
}

//! Minimal systemd D-Bus client for managing transient scopes (Piece 3g-1).
//!
//! Speaks D-Bus v1 directly over the system bus Unix socket with no extra crates:
//! `StartTransientUnit` (`PIDs`, `Slice`, `Delegate=yes`), `JobRemoved` waits,
//! and `StopUnit`. Bus errors and non-`"done"` jobs are always returned as `Err`.

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub const SYSTEM_BUS_PATH: &str = "/run/dbus/system_bus_socket";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FIELDS_LEN: usize = 64 * 1024;
const MAX_BODY_LEN: usize = 4 * 1024 * 1024;
const MAX_PENDING_JOBS: usize = 256;

const MSG_METHOD_CALL: u8 = 1;
const MSG_METHOD_RETURN: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_SIGNAL: u8 = 4;

const HDR_PATH: u8 = 1;
const HDR_INTERFACE: u8 = 2;
const HDR_MEMBER: u8 = 3;
const HDR_ERROR_NAME: u8 = 4;
const HDR_REPLY_SERIAL: u8 = 5;
const HDR_DESTINATION: u8 = 6;
const HDR_SIGNATURE: u8 = 8;

const DBUS_SVC: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const SYSTEMD_DEST: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MGR: &str = "org.freedesktop.systemd1.Manager";
const JOB_REMOVED_MATCH: &str = "type='signal',sender='org.freedesktop.systemd1',\
    interface='org.freedesktop.systemd1.Manager',path='/org/freedesktop/systemd1',\
    member='JobRemoved'";

/// A property passed to systemd's `StartTransientUnit` (`a(sv)`).
#[derive(Debug, Clone, Copy)]
pub enum Property<'a> {
    Bool(&'a str, bool),
    Str(&'a str, &'a str),
    U32List(&'a str, &'a [u32]),
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Protocol(String),
    Bus { name: String, message: String },
    JobFailed { unit: String, result: String },
}

impl Error {
    pub fn bus_error_name(&self) -> Option<&str> {
        match self { Error::Bus { name, .. } => Some(name.as_str()), _ => None }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "systemd D-Bus I/O error: {e}"),
            Error::Protocol(m) => write!(f, "systemd D-Bus protocol error: {m}"),
            Error::Bus { name, message } => write!(f, "systemd D-Bus error {name}: {message}"),
            Error::JobFailed { unit, result } => write!(f, "systemd job for {unit} failed: {result}"),
        }
    }
}

impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self { Self::Io(e) }
}

struct JobRemoved { job: String, unit: String, result: String }

/// Synchronous D-Bus client for systemd's `Manager` interface.
pub struct SystemdClient {
    stream: UnixStream,
    next_serial: u32,
    pending_jobs: VecDeque<JobRemoved>,
}

impl SystemdClient {
    pub fn connect() -> Result<Self, Error> {
        Self::connect_stream(UnixStream::connect(SYSTEM_BUS_PATH)?)
    }

    pub fn connect_stream(stream: UnixStream) -> Result<Self, Error> {
        stream.set_read_timeout(Some(DEFAULT_TIMEOUT))?;
        stream.set_write_timeout(Some(DEFAULT_TIMEOUT))?;
        let mut c = Self { stream, next_serial: 1, pending_jobs: VecDeque::new() };
        c.sasl_auth()?;
        c.call(DBUS_SVC, DBUS_PATH, DBUS_SVC, "Hello", "", &[])?;
        let mut match_body = Writer::new();
        match_body.string(JOB_REMOVED_MATCH);
        c.call(DBUS_SVC, DBUS_PATH, DBUS_SVC, "AddMatch", "s", &match_body.buf)?;
        c.call(SYSTEMD_DEST, SYSTEMD_PATH, SYSTEMD_MGR, "Subscribe", "", &[])?;
        Ok(c)
    }

    /// Create a transient delegated scope (`Delegate=yes`) under `slice` with `pids`,
    /// waiting until systemd's `JobRemoved` signal reports `"done"`.
    pub fn start_scope(&mut self, name: &str, slice: &str, pids: &[u32]) -> Result<(), Error> {
        if !name.ends_with(".scope") || name.len() <= ".scope".len() {
            return Err(Error::Protocol(format!("invalid scope name: {name:?}")));
        }
        if pids.is_empty() {
            return Err(Error::Protocol("start_scope requires at least one PID".into()));
        }
        let mut props = Vec::with_capacity(3);
        props.push(Property::U32List("PIDs", pids));
        if !slice.is_empty() { props.push(Property::Str("Slice", slice)); }
        props.push(Property::Bool("Delegate", true));
        self.start_transient_unit(name, "replace", &props)
    }

    pub fn start_transient_unit(&mut self, name: &str, mode: &str, props: &[Property<'_>]) -> Result<(), Error> {
        if name.is_empty() {
            return Err(Error::Protocol("unit name must not be empty".into()));
        }
        let mut body = Writer::new();
        body.string(name);
        body.string(mode);
        body.array(8, |w| {
            for &prop in props {
                w.align(8);
                match prop {
                    Property::Bool(k, v) => { w.string(k); w.sig("b"); w.u32(u32::from(v)); }
                    Property::Str(k, v) => { w.string(k); w.sig("s"); w.string(v); }
                    Property::U32List(k, list) => {
                        w.string(k);
                        w.sig("au");
                        w.array(4, |aw| { for &n in list { aw.u32(n); } });
                    }
                }
            }
        });
        body.array(8, |_| {}); // aux: empty a(sa(sv)), padded to 8-byte struct alignment.
        let reply = self.call(SYSTEMD_DEST, SYSTEMD_PATH, SYSTEMD_MGR, "StartTransientUnit", "ssa(sv)a(sa(sv))", &body.buf)?;
        let job = Reader::new(&reply.body, reply.le).string()?;
        self.wait_job(&job)
    }

    /// Stop `name` (`StopUnit` with mode `"replace"`) and wait for `JobRemoved`.
    pub fn stop_unit(&mut self, name: &str) -> Result<(), Error> {
        if name.is_empty() {
            return Err(Error::Protocol("unit name must not be empty".into()));
        }
        let mut body = Writer::new();
        body.string(name);
        body.string("replace");
        let reply = self.call(SYSTEMD_DEST, SYSTEMD_PATH, SYSTEMD_MGR, "StopUnit", "ss", &body.buf)?;
        let job = Reader::new(&reply.body, reply.le).string()?;
        self.wait_job(&job)
    }

    fn sasl_auth(&mut self) -> Result<(), Error> {
        let uid = unsafe { libc::geteuid() }.to_string();
        let mut hex = String::with_capacity(uid.len() * 2);
        for b in uid.as_bytes() { let _ = write!(&mut hex, "{b:02x}"); }
        self.stream.write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())?;
        let line = read_crlf_line(&mut self.stream)?;
        if !line.starts_with("OK ") {
            return Err(Error::Protocol(format!("D-Bus auth rejected: {line}")));
        }
        self.stream.write_all(b"BEGIN\r\n")?;
        Ok(())
    }

    fn call(&mut self, dest: &str, path: &str, iface: &str, member: &str, sig: &str, body: &[u8]) -> Result<Message, Error> {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.checked_add(1).unwrap_or(1);
        let mut w = Writer::new();
        w.buf.extend_from_slice(&[b'l', MSG_METHOD_CALL, 0, 1]);
        w.u32(body.len() as u32);
        w.u32(serial);
        w.array(8, |hw| {
            hw.hdr_str(HDR_PATH, "o", path);
            hw.hdr_str(HDR_INTERFACE, "s", iface);
            hw.hdr_str(HDR_MEMBER, "s", member);
            hw.hdr_str(HDR_DESTINATION, "s", dest);
            if !sig.is_empty() {
                hw.align(8);
                hw.buf.push(HDR_SIGNATURE);
                hw.sig("g");
                hw.sig(sig);
            }
        });
        w.align(8);
        w.buf.extend_from_slice(body);
        self.stream.write_all(&w.buf)?;

        loop {
            let msg = read_message(&mut self.stream)?;
            if msg.msg_type == MSG_SIGNAL {
                if let Some(j) = parse_job_removed(&msg) { self.push_pending_job(j); }
                continue;
            }
            if msg.reply_serial != Some(serial) { continue; }
            return match msg.msg_type {
                MSG_METHOD_RETURN => Ok(msg),
                MSG_ERROR => Err(parse_bus_error(&msg)),
                t => Err(Error::Protocol(format!("unexpected D-Bus message type {t}"))),
            };
        }
    }

    fn wait_job(&mut self, job_path: &str) -> Result<(), Error> {
        if let Some(pos) = self.pending_jobs.iter().position(|j| j.job == job_path) {
            return check_job_result(self.pending_jobs.remove(pos).unwrap());
        }
        loop {
            let msg = read_message(&mut self.stream)?;
            if msg.msg_type == MSG_SIGNAL {
                if let Some(j) = parse_job_removed(&msg) {
                    if j.job == job_path { return check_job_result(j); }
                    self.push_pending_job(j);
                }
            }
        }
    }

    fn push_pending_job(&mut self, removed: JobRemoved) {
        if self.pending_jobs.len() >= MAX_PENDING_JOBS { self.pending_jobs.pop_front(); }
        self.pending_jobs.push_back(removed);
    }
}

fn check_job_result(j: JobRemoved) -> Result<(), Error> {
    if j.result == "done" { Ok(()) } else { Err(Error::JobFailed { unit: j.unit, result: j.result }) }
}

fn read_crlf_line(stream: &mut UnixStream) -> Result<String, Error> {
    let (mut buf, mut byte) = (Vec::with_capacity(64), [0u8; 1]);
    while buf.len() < 512 {
        stream.read_exact(&mut byte)?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return String::from_utf8(buf).map_err(|_| Error::Protocol("non-UTF-8 SASL line".into()));
        }
    }
    Err(Error::Protocol("SASL response line too long".into()))
}

struct Message {
    le: bool,
    msg_type: u8,
    reply_serial: Option<u32>,
    error_name: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    signature: Option<String>,
    body: Vec<u8>,
}

fn read_message(stream: &mut UnixStream) -> Result<Message, Error> {
    let mut fixed = [0u8; 16];
    stream.read_exact(&mut fixed)?;
    let le = match fixed[0] {
        b'l' => true,
        b'B' => false,
        b => return Err(Error::Protocol(format!("unknown D-Bus endian byte {b:#x}"))),
    };
    if fixed[3] != 1 {
        return Err(Error::Protocol(format!("unsupported D-Bus version {}", fixed[3])));
    }
    let body_len = read_u32_raw(&fixed[4..8], le) as usize;
    let fields_len = read_u32_raw(&fixed[12..16], le) as usize;
    if fields_len > MAX_FIELDS_LEN || body_len > MAX_BODY_LEN {
        return Err(Error::Protocol(format!("D-Bus message too large ({fields_len}/{body_len})")));
    }
    let pad = (8 - (fields_len % 8)) % 8;
    let mut rest = vec![0u8; fields_len + pad + body_len];
    stream.read_exact(&mut rest)?;

    let (mut reply_serial, mut error_name, mut interface, mut member, mut signature) =
        (None, None, None, None, None);
    let mut r = Reader::new(&rest[..fields_len], le);
    while r.remaining() > 0 {
        r.align(8)?;
        let code = r.u8()?;
        let sig = r.sig()?;
        match (code, sig.as_str()) {
            (HDR_INTERFACE, "s") => interface = Some(r.string()?),
            (HDR_MEMBER, "s") => member = Some(r.string()?),
            (HDR_ERROR_NAME, "s") => error_name = Some(r.string()?),
            (HDR_REPLY_SERIAL, "u") => reply_serial = Some(r.u32()?),
            (HDR_SIGNATURE, "g") => signature = Some(r.sig()?),
            (_, other) => r.skip_basic(other)?,
        }
    }
    let body = rest.split_off(fields_len + pad);
    Ok(Message { le, msg_type: fixed[1], reply_serial, error_name, interface, member, signature, body })
}

fn parse_bus_error(msg: &Message) -> Error {
    let name = msg.error_name.clone().unwrap_or_else(|| "org.freedesktop.DBus.Error.Failed".into());
    let message = if msg.signature.as_deref().is_some_and(|s| s.starts_with('s')) {
        Reader::new(&msg.body, msg.le).string().unwrap_or_default()
    } else {
        String::new()
    };
    Error::Bus { name, message }
}

fn parse_job_removed(msg: &Message) -> Option<JobRemoved> {
    if msg.interface.as_deref() != Some(SYSTEMD_MGR) || msg.member.as_deref() != Some("JobRemoved") {
        return None;
    }
    let mut r = Reader::new(&msg.body, msg.le);
    let _id = r.u32().ok()?;
    Some(JobRemoved { job: r.string().ok()?, unit: r.string().ok()?, result: r.string().ok()? })
}

struct Writer { buf: Vec<u8> }

impl Writer {
    fn new() -> Self { Self { buf: Vec::new() } }
    fn align(&mut self, n: usize) {
        let rem = self.buf.len() % n;
        if rem != 0 { self.buf.resize(self.buf.len() + (n - rem), 0); }
    }
    fn u32(&mut self, v: u32) { self.align(4); self.buf.extend_from_slice(&v.to_le_bytes()); }
    fn string(&mut self, s: &str) { self.u32(s.len() as u32); self.buf.extend_from_slice(s.as_bytes()); self.buf.push(0); }
    fn sig(&mut self, s: &str) { self.buf.push(s.len() as u8); self.buf.extend_from_slice(s.as_bytes()); self.buf.push(0); }
    fn hdr_str(&mut self, code: u8, sig: &str, val: &str) { self.align(8); self.buf.push(code); self.sig(sig); self.string(val); }
    fn array(&mut self, elem_align: usize, f: impl FnOnce(&mut Self)) {
        self.align(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_le_bytes());
        self.align(elem_align);
        let start = self.buf.len();
        f(self);
        let len = (self.buf.len() - start) as u32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
    }
}

struct Reader<'a> { buf: &'a [u8], pos: usize, le: bool }

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], le: bool) -> Self { Self { buf, pos: 0, le } }
    fn remaining(&self) -> usize { self.buf.len().saturating_sub(self.pos) }
    fn align(&mut self, n: usize) -> Result<(), Error> {
        let rem = self.pos % n;
        if rem != 0 { let _ = self.take(n - rem)?; }
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.remaining() < n { return Err(Error::Protocol("truncated D-Bus message".into())); }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> { Ok(self.take(1)?[0]) }
    fn u32(&mut self) -> Result<u32, Error> { self.align(4)?; Ok(read_u32_raw(self.take(4)?, self.le)) }
    fn string(&mut self) -> Result<String, Error> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        if self.u8()? != 0 { return Err(Error::Protocol("unterminated D-Bus string".into())); }
        String::from_utf8(bytes.to_vec()).map_err(|_| Error::Protocol("non-UTF-8 D-Bus string".into()))
    }
    fn sig(&mut self) -> Result<String, Error> {
        let len = self.u8()? as usize;
        let bytes = self.take(len)?;
        if self.u8()? != 0 { return Err(Error::Protocol("unterminated D-Bus signature".into())); }
        String::from_utf8(bytes.to_vec()).map_err(|_| Error::Protocol("non-UTF-8 D-Bus signature".into()))
    }
    fn skip_basic(&mut self, sig: &str) -> Result<(), Error> {
        match sig {
            "y" => { self.take(1)?; }
            "n" | "q" => { self.align(2)?; self.take(2)?; }
            "b" | "i" | "u" | "h" => { self.u32()?; }
            "x" | "t" | "d" => { self.align(8)?; self.take(8)?; }
            "s" | "o" => { self.string()?; }
            "g" => { self.sig()?; }
            other => return Err(Error::Protocol(format!("unsupported header variant {other:?}"))),
        }
        Ok(())
    }
}

fn read_u32_raw(bytes: &[u8], le: bool) -> u32 {
    let arr: [u8; 4] = bytes.try_into().unwrap();
    if le { u32::from_le_bytes(arr) } else { u32::from_be_bytes(arr) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn write_reply(stream: &mut UnixStream, serial: u32, reply_to: u32, sig: &str, body: &[u8]) {
        let mut w = Writer::new();
        w.buf.extend_from_slice(&[b'l', MSG_METHOD_RETURN, 0, 1]);
        w.u32(body.len() as u32);
        w.u32(serial);
        w.array(8, |hw| {
            hw.align(8);
            hw.buf.push(HDR_REPLY_SERIAL);
            hw.sig("u");
            hw.u32(reply_to);
            if !sig.is_empty() {
                hw.align(8);
                hw.buf.push(HDR_SIGNATURE);
                hw.sig("g");
                hw.sig(sig);
            }
        });
        w.align(8);
        w.buf.extend_from_slice(body);
        stream.write_all(&w.buf).unwrap();
    }

    fn write_error(
        stream: &mut UnixStream,
        serial: u32,
        reply_to: u32,
        err_name: &str,
        err_msg: &str,
    ) {
        let mut body = Writer::new();
        body.string(err_msg);
        let mut w = Writer::new();
        w.buf.extend_from_slice(&[b'l', MSG_ERROR, 0, 1]);
        w.u32(body.buf.len() as u32);
        w.u32(serial);
        w.array(8, |hw| {
            hw.hdr_str(HDR_ERROR_NAME, "s", err_name);
            hw.align(8);
            hw.buf.push(HDR_REPLY_SERIAL);
            hw.sig("u");
            hw.u32(reply_to);
            hw.align(8);
            hw.buf.push(HDR_SIGNATURE);
            hw.sig("g");
            hw.sig("s");
        });
        w.align(8);
        w.buf.extend_from_slice(&body.buf);
        stream.write_all(&w.buf).unwrap();
    }

    fn write_job_removed(
        stream: &mut UnixStream,
        serial: u32,
        id: u32,
        job: &str,
        unit: &str,
        result: &str,
    ) {
        let mut body = Writer::new();
        body.u32(id);
        body.string(job);
        body.string(unit);
        body.string(result);
        let mut w = Writer::new();
        w.buf.extend_from_slice(&[b'l', MSG_SIGNAL, 0, 1]);
        w.u32(body.buf.len() as u32);
        w.u32(serial);
        w.array(8, |hw| {
            hw.hdr_str(HDR_PATH, "o", SYSTEMD_PATH);
            hw.hdr_str(HDR_INTERFACE, "s", SYSTEMD_MGR);
            hw.hdr_str(HDR_MEMBER, "s", "JobRemoved");
            hw.align(8);
            hw.buf.push(HDR_SIGNATURE);
            hw.sig("g");
            hw.sig("uoss");
        });
        w.align(8);
        w.buf.extend_from_slice(&body.buf);
        stream.write_all(&w.buf).unwrap();
    }

    fn fake_bus_handshake(server: &mut UnixStream) {
        let mut nul = [0u8; 1];
        server.read_exact(&mut nul).unwrap();
        assert_eq!(nul[0], 0);
        let auth = read_crlf_line(server).unwrap();
        assert!(auth.starts_with("AUTH EXTERNAL "), "unexpected auth: {auth}");
        server
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .unwrap();
        assert_eq!(read_crlf_line(server).unwrap(), "BEGIN");

        for (idx, expected) in ["Hello", "AddMatch", "Subscribe"].iter().enumerate() {
            let msg = read_message(server).unwrap();
            assert_eq!(msg.msg_type, MSG_METHOD_CALL);
            assert_eq!(msg.member.as_deref(), Some(*expected));
            if *expected == "Hello" {
                let mut b = Writer::new();
                b.string(":1.42");
                write_reply(server, 100 + idx as u32, (idx + 1) as u32, "s", &b.buf);
            } else {
                write_reply(server, 100 + idx as u32, (idx + 1) as u32, "", &[]);
            }
        }
    }

    #[test]
    fn start_scope_and_stop_unit_over_dbus() {
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || {
            fake_bus_handshake(&mut server_sock);

            let msg = read_message(&mut server_sock).unwrap();
            assert_eq!(msg.member.as_deref(), Some("StartTransientUnit"));
            assert_eq!(msg.signature.as_deref(), Some("ssa(sv)a(sa(sv))"));

            let mut r = Reader::new(&msg.body, msg.le);
            assert_eq!(r.string().unwrap(), "kiri-test.scope");
            assert_eq!(r.string().unwrap(), "replace");
            let props_len = r.u32().unwrap() as usize;
            r.align(8).unwrap();
            let props_end = r.pos + props_len;
            let (mut saw_pids, mut saw_slice, mut saw_delegate) = (false, false, false);
            while r.pos < props_end {
                r.align(8).unwrap();
                let key = r.string().unwrap();
                let vsig = r.sig().unwrap();
                match (key.as_str(), vsig.as_str()) {
                    ("PIDs", "au") => {
                        assert_eq!(r.u32().unwrap(), 4);
                        assert_eq!(r.u32().unwrap(), 1234);
                        saw_pids = true;
                    }
                    ("Slice", "s") => {
                        assert_eq!(r.string().unwrap(), "kiri-test.slice");
                        saw_slice = true;
                    }
                    ("Delegate", "b") => {
                        assert_eq!(r.u32().unwrap(), 1);
                        saw_delegate = true;
                    }
                    other => panic!("unexpected property: {other:?}"),
                }
            }
            assert!(saw_pids && saw_slice && saw_delegate);
            assert_eq!(r.u32().unwrap(), 0);
            r.align(8).unwrap();
            assert_eq!(r.remaining(), 0);

            // Emit JobRemoved before METHOD_RETURN (plus an unrelated job) to test buffering.
            write_job_removed(
                &mut server_sock,
                200,
                7,
                "/org/freedesktop/systemd1/job/999",
                "other.scope",
                "done",
            );
            write_job_removed(
                &mut server_sock,
                201,
                8,
                "/org/freedesktop/systemd1/job/10",
                "kiri-test.scope",
                "done",
            );
            let mut job_body = Writer::new();
            job_body.string("/org/freedesktop/systemd1/job/10");
            write_reply(&mut server_sock, 202, 4, "o", &job_body.buf);

            let stop_msg = read_message(&mut server_sock).unwrap();
            assert_eq!(stop_msg.member.as_deref(), Some("StopUnit"));
            let mut sr = Reader::new(&stop_msg.body, stop_msg.le);
            assert_eq!(sr.string().unwrap(), "kiri-test.scope");
            assert_eq!(sr.string().unwrap(), "replace");

            let mut stop_job = Writer::new();
            stop_job.string("/org/freedesktop/systemd1/job/11");
            write_reply(&mut server_sock, 203, 5, "o", &stop_job.buf);
            write_job_removed(
                &mut server_sock,
                204,
                11,
                "/org/freedesktop/systemd1/job/11",
                "kiri-test.scope",
                "done",
            );
        });

        let mut c = SystemdClient::connect_stream(client_sock).expect("connect");
        c.start_scope("kiri-test.scope", "kiri-test.slice", &[1234])
            .expect("start_scope");
        c.stop_unit("kiri-test.scope").expect("stop_unit");
        server.join().unwrap();
    }

    #[test]
    fn bus_error_and_failed_job_are_reported_never_ignored() {
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || {
            fake_bus_handshake(&mut server_sock);

            let m1 = read_message(&mut server_sock).unwrap();
            assert_eq!(m1.member.as_deref(), Some("StopUnit"));
            write_error(
                &mut server_sock,
                300,
                4,
                "org.freedesktop.systemd1.NoSuchUnit",
                "Unit missing.scope not loaded.",
            );

            let m2 = read_message(&mut server_sock).unwrap();
            assert_eq!(m2.member.as_deref(), Some("StartTransientUnit"));
            let mut job_body = Writer::new();
            job_body.string("/org/freedesktop/systemd1/job/55");
            write_reply(&mut server_sock, 301, 5, "o", &job_body.buf);
            write_job_removed(
                &mut server_sock,
                302,
                55,
                "/org/freedesktop/systemd1/job/55",
                "kiri-bad.scope",
                "failed",
            );
        });

        let mut c = SystemdClient::connect_stream(client_sock).expect("connect");
        let err = c.stop_unit("missing.scope").unwrap_err();
        assert_eq!(err.bus_error_name(), Some("org.freedesktop.systemd1.NoSuchUnit"));
        assert!(err.to_string().contains("not loaded"));

        let job_err = c
            .start_scope("kiri-bad.scope", "kiri-test.slice", &[42])
            .unwrap_err();
        assert!(
            matches!(job_err, Error::JobFailed { ref result, .. } if result == "failed"),
            "expected JobFailed, got {job_err:?}"
        );
        server.join().unwrap();
    }

    #[test]
    fn invalid_scope_arguments_are_rejected() {
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || fake_bus_handshake(&mut server_sock));
        let mut c = SystemdClient::connect_stream(client_sock).expect("connect");
        assert!(c.start_scope("not-a-scope", "s.slice", &[1]).is_err());
        assert!(c.start_scope("empty-pids.scope", "s.slice", &[]).is_err());
        assert!(c.stop_unit("").is_err());
        server.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_systemd_scope_lifecycle() {
        if std::env::var_os("KIRI_SYSTEMD_LIVE_TEST").is_none() {
            return;
        }
        use std::process::Command;

        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("spawn /bin/sleep");
        let pid = child.id();
        let scope = format!("kiri-3g1-test-{pid}.scope");
        let slice = "kiri-3g1-test.slice";

        let mut client = SystemdClient::connect().expect("connect system bus");
        let res = (|| -> Result<(), String> {
            client
                .start_scope(&scope, slice, &[pid])
                .map_err(|e| format!("start_scope: {e}"))?;

            let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .map_err(|e| format!("read /proc/{pid}/cgroup: {e}"))?;
            if !cg.contains(slice) || !cg.contains(&scope) {
                return Err(format!("expected {slice} and {scope} in cgroup, got: {cg:?}"));
            }

            let del = Command::new("systemctl")
                .args(["show", "-p", "Delegate", "--value", &scope])
                .output()
                .map_err(|e| format!("systemctl show Delegate: {e}"))?;
            if String::from_utf8_lossy(&del.stdout).trim() != "yes" {
                return Err(format!(
                    "expected Delegate=yes on {scope}, got: {:?}",
                    String::from_utf8_lossy(&del.stdout)
                ));
            }

            client
                .stop_unit(&scope)
                .map_err(|e| format!("stop_unit: {e}"))?;

            let active = Command::new("systemctl")
                .args(["is-active", &scope])
                .output()
                .map_err(|e| format!("systemctl is-active: {e}"))?;
            if active.status.success() {
                return Err(format!(
                    "expected {scope} stopped, got: {:?}",
                    String::from_utf8_lossy(&active.stdout)
                ));
            }

            let missing = format!("kiri-3g1-missing-{pid}.scope");
            match client.stop_unit(&missing) {
                Err(Error::Bus { name, .. }) if name == "org.freedesktop.systemd1.NoSuchUnit" => {}
                other => {
                    return Err(format!("expected NoSuchUnit for {missing}, got: {other:?}"));
                }
            }
            Ok(())
        })();

        let _ = child.kill();
        let _ = child.wait();
        let _ = client.stop_unit(&scope);
        let _ = client.stop_unit(slice);
        if let Err(msg) = res {
            panic!("{msg}");
        }
    }
}

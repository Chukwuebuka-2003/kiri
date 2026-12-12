//! The CRI streaming server (DESIGN.md 8.3): HTTP/1.1 on 127.0.0.1, one
//! port for the daemon's life, opened on first use. Exec, Attach and
//! PortForward hand out a URL with a single-use random token (1-minute
//! TTL, at most 1000 waiting); the client upgrades to WebSocket
//! (`v5`..`v2`/`channel.k8s.io`, `base64.channel.k8s.io`, or SPDY tunnelled
//! in it for port-forward) or to SPDY/3.1 (remotecommand `v4.channel.k8s.io`...,
//! and `portforward.k8s.io`).

use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use kiri_api_proto::runtime::v1 as pb;
use kiri_proto::Stream;
use serde_json::json;
use tonic::Status;

use super::logs::Chan;
use super::spdy::{self, Frame};
use super::{containers, store, ws, NS};
use crate::daemon::containerd::{tasks, Ctx};

const MAX_TOKENS: usize = 1000;
const TOKEN_TTL: Duration = Duration::from_secs(60);
/// Connections at once, and port-forward streams in one connection.
const MAX_SESSIONS: usize = 256;
/// Unauthenticated connections allowed in HTTP head parsing at once, so local
/// or hostNetwork peers cannot starve authenticated streaming sessions.
const MAX_PREAUTH_SESSIONS: usize = 32;
/// Idle timeout for port-forward connections (prevents half-open leaks).
const FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
const MAX_FORWARDS: usize = 128;
/// Port-forward streams in all connections together: each is a thread and
/// about three descriptors, and sessions × MAX_FORWARDS would run the
/// daemon out of descriptors.
const MAX_FORWARDS_TOTAL: usize = 256;
static FORWARDS: AtomicUsize = AtomicUsize::new(0);

/// One port-forward stream's place in [`MAX_FORWARDS_TOTAL`], given back
/// when dropped.
struct ForwardSlot;

impl ForwardSlot {
    fn take() -> Option<ForwardSlot> {
        FORWARDS.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < MAX_FORWARDS_TOTAL).then_some(n + 1)).ok().map(|_| ForwardSlot)
    }
}

impl Drop for ForwardSlot {
    fn drop(&mut self) {
        FORWARDS.fetch_sub(1, Ordering::AcqRel);
    }
}
/// How long a client has for its request head and its streams.
const SETUP: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
enum Req {
    Exec { cid: String, cmd: Vec<String>, tty: bool, stdin: bool, stdout: bool, stderr: bool },
    Attach { cid: String, tty: bool, stdin: bool, stdout: bool, stderr: bool },
    Forward { pod: String, ports: Vec<i32> },
}

#[derive(Default)]
struct Inner {
    port: u16,
    tokens: HashMap<String, (Req, Instant)>,
}

#[derive(Default)]
pub struct Server {
    inner: Mutex<Inner>,
    sessions: Arc<AtomicUsize>,
    preauth: Arc<AtomicUsize>,
}

impl Server {
    pub fn counts(&self) -> serde_json::Value {
        let i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        json!({"port": i.port, "tokens": i.tokens.len(), "sessions": self.sessions.load(Ordering::Relaxed)})
    }

    fn take(&self, token: &str) -> Option<Req> {
        let mut i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        i.tokens.retain(|_, (_, t)| t.elapsed() < TOKEN_TTL);
        i.tokens.remove(token).map(|(r, _)| r)
    }
}

/// A URL for a request: the listener started on first use.
#[allow(clippy::result_large_err)]
fn url(ctx: &Ctx, kind: &str, req: Req) -> Result<String, Status> {
    let srv = &ctx.cri.streams;
    let mut i = srv.inner.lock().unwrap_or_else(|e| e.into_inner());
    i.tokens.retain(|_, (_, t)| t.elapsed() < TOKEN_TTL);
    if i.tokens.len() >= MAX_TOKENS {
        return Err(Status::resource_exhausted(format!("{MAX_TOKENS} streaming requests waiting already")));
    }
    if i.port == 0 {
        let l = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| Status::internal(format!("streaming server: {e}")))?;
        i.port = l.local_addr().map_err(|e| Status::internal(e.to_string()))?.port();
        let sessions = srv.sessions.clone();
        let preauth = srv.preauth.clone();
        std::thread::Builder::new().name("kiri-cri-stream".into()).spawn(move || listen(l, sessions, preauth)).map_err(|e| Status::internal(e.to_string()))?;
    }
    let token = crate::daemon::engine::random_hex(16);
    i.tokens.insert(token.clone(), (req, Instant::now()));
    Ok(format!("http://127.0.0.1:{}/{kind}/{token}", i.port))
}

fn check_flags(stdin: bool, stdout: bool, stderr: bool, tty: bool) -> Result<(), Status> {
    if !(stdin || stdout || stderr) {
        return Err(Status::invalid_argument("one of stdin, stdout, or stderr must be set"));
    }
    if tty && stderr {
        return Err(Status::invalid_argument("tty and stderr cannot both be true"));
    }
    Ok(())
}

fn running_container(ctx: &Ctx, id: &str) -> Result<String, Status> {
    let recs = ctx.cri.store.lock();
    let k = store::resolve(&recs.containers, id).ok_or_else(|| Status::not_found(format!("container {id:?} not found")))?;
    if recs.containers[k].state != store::RUNNING {
        return Err(Status::failed_precondition(format!("container {k} is not running")));
    }
    Ok(k.to_owned())
}

#[allow(clippy::result_large_err)]
pub fn exec(ctx: &Ctx, r: pb::ExecRequest) -> Result<String, Status> {
    check_flags(r.stdin, r.stdout, r.stderr, r.tty)?;
    if r.cmd.is_empty() {
        return Err(Status::invalid_argument("cmd must not be empty"));
    }
    let cid = running_container(ctx, &r.container_id)?;
    url(ctx, "exec", Req::Exec { cid, cmd: r.cmd, tty: r.tty, stdin: r.stdin, stdout: r.stdout, stderr: r.stderr })
}

#[allow(clippy::result_large_err)]
pub fn attach(ctx: &Ctx, r: pb::AttachRequest) -> Result<String, Status> {
    check_flags(r.stdin, r.stdout, r.stderr, r.tty)?;
    let cid = running_container(ctx, &r.container_id)?;
    url(ctx, "attach", Req::Attach { cid, tty: r.tty, stdin: r.stdin, stdout: r.stdout, stderr: r.stderr })
}

#[allow(clippy::result_large_err)]
pub fn port_forward(ctx: &Ctx, r: pb::PortForwardRequest) -> Result<String, Status> {
    let pod = {
        let recs = ctx.cri.store.lock();
        let k = store::resolve(&recs.pods, &r.pod_sandbox_id).ok_or_else(|| Status::not_found(format!("sandbox {:?} not found", r.pod_sandbox_id)))?;
        if !recs.pods[k].ready {
            return Err(Status::failed_precondition(format!("sandbox {k} is not ready")));
        }
        k.to_owned()
    };
    if r.port.iter().any(|p| !(1..=65535).contains(p)) {
        return Err(Status::invalid_argument("ports must be in 1-65535"));
    }
    url(ctx, "portforward", Req::Forward { pod, ports: r.port })
}

struct PreAuthGuard {
    counter: Arc<AtomicUsize>,
    released: bool,
}

impl PreAuthGuard {
    fn release(&mut self) {
        if !self.released {
            self.released = true;
            self.counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for PreAuthGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn listen(l: TcpListener, sessions: Arc<AtomicUsize>, preauth: Arc<AtomicUsize>) {
    for s in l.incoming() {
        let Ok(s) = s else { continue };
        let preauth_taken = preauth
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < MAX_PREAUTH_SESSIONS).then_some(n + 1))
            .is_ok();
        if !preauth_taken {
            let _ = (&s).write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        }
        let session_taken = sessions
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < MAX_SESSIONS).then_some(n + 1))
            .is_ok();
        if !session_taken {
            preauth.fetch_sub(1, Ordering::AcqRel);
            let _ = (&s).write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        }
        let sessions2 = sessions.clone();
        let guard = PreAuthGuard { counter: preauth.clone(), released: false };
        let r = std::thread::Builder::new().name("kiri-cri-session".into()).spawn(move || {
            if let Some(ctx) = crate::daemon::containerd::context()
                && let Err(e) = session(&ctx, s, guard)
            {
                crate::diag::warn!("CRI streaming session failed", error = e);
            }
            sessions2.fetch_sub(1, Ordering::AcqRel);
        });
        if r.is_err() {
            sessions.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct Head {
    path: String,
    headers: HashMap<String, String>,
}

/// The whole request head, from the first byte: kept short so unauthenticated
/// local peers cannot tie up pre-auth slots for long.
const HEAD_DEADLINE: Duration = Duration::from_secs(3);
const MAX_HEAD: usize = 8 * 1024;

/// One line of the head, by `deadline`: the socket's read timeout is what
/// is left before each read.
fn head_line(r: &mut io::BufReader<TcpStream>, line: &mut Vec<u8>, deadline: Instant, room: usize) -> io::Result<usize> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad request head");
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request head too slow"));
        }
        r.get_ref().set_read_timeout(Some(left))?;
        let buf = match r.fill_buf() {
            Ok(b) => b,
            // A read timeout (EAGAIN on macOS) is the deadline.
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "request head too slow"));
            }
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(line.len());
        }
        let (n, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if line.len() + n > room {
            return Err(bad());
        }
        line.extend_from_slice(&buf[..n]);
        r.consume(n);
        if done {
            return Ok(line.len());
        }
    }
}

fn read_head(r: &mut io::BufReader<TcpStream>, deadline: Instant) -> io::Result<Head> {
    let mut total = 0;
    let mut first = String::new();
    let mut headers = HashMap::new();
    loop {
        let mut raw = Vec::new();
        let n = head_line(r, &mut raw, deadline, MAX_HEAD - total)?;
        total += n;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad request head"));
        }
        let line = String::from_utf8(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad request head"))?;
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if first.is_empty() {
            first = l.to_owned();
        } else if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            headers.entry(k).and_modify(|e: &mut String| {
                e.push_str(", ");
                e.push_str(v);
            }).or_insert_with(|| v.to_owned());
        }
    }
    r.get_ref().set_read_timeout(Some(SETUP))?;
    let mut parts = first.split(' ');
    let (_method, path) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    Ok(Head { path: path.split('?').next().unwrap_or_default().to_owned(), headers })
}

fn respond(s: &mut TcpStream, status: &str, body: &str) {
    let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

/// Offered protocols, first the client's preference.
fn offered(v: Option<&String>) -> Vec<String> {
    v.map(|v| v.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
}

fn session(ctx: &Arc<Ctx>, s: TcpStream, mut preauth: PreAuthGuard) -> io::Result<()> {
    s.set_read_timeout(Some(SETUP))?;
    // A client that stops reading its output loses the session, not a
    // thread for ever.
    s.set_write_timeout(Some(Duration::from_secs(60)))?;
    let _ = s.set_nodelay(true);
    let mut w = s.try_clone()?;
    let mut r = io::BufReader::new(s.try_clone()?);
    let head = read_head(&mut r, Instant::now() + HEAD_DEADLINE)?;
    let mut parts = head.path.trim_start_matches('/').splitn(2, '/');
    let (kind, token) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    let Some(req) = ctx.cri.streams.take(token) else {
        respond(&mut w, "404 Not Found", "unknown or expired streaming token\n");
        return Ok(());
    };
    preauth.release();
    let kind_ok = matches!((&req, kind), (Req::Exec { .. }, "exec") | (Req::Attach { .. }, "attach") | (Req::Forward { .. }, "portforward"));
    if !kind_ok {
        respond(&mut w, "404 Not Found", "unknown streaming request\n");
        return Ok(());
    }
    let upgrade = head.headers.get("upgrade").map(|u| u.to_ascii_lowercase()).unwrap_or_default();
    if upgrade == "websocket" {
        let key = head.headers.get("sec-websocket-key").cloned().unwrap_or_default();
        let protos = offered(head.headers.get("sec-websocket-protocol"));
        let want: &[&str] = if matches!(req, Req::Forward { .. }) { &["SPDY/3.1+portforward.k8s.io"] } else { WS_REMOTE_PROTOS };
        let Some(proto) = protos.iter().find(|p| want.contains(&p.as_str())).cloned() else {
            respond(&mut w, "400 Bad Request", &format!("no supported subprotocol; supported: {}\n", want.join(", ")));
            return Ok(());
        };
        write!(w, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {proto}\r\n\r\n", ws::accept(&key))?;
        w.flush()?;
        return match req {
            Req::Forward { pod, ports } => {
                r.get_ref().set_read_timeout(Some(FORWARD_IDLE_TIMEOUT))?;
                let (wr, rd) = ws_tunnel(r, w.try_clone()?);
                spdy_forward(ctx, &pod, &ports, Box::new(rd), Box::new(wr), Box::new(move || {
                    let _ = w.shutdown(Shutdown::Both);
                }))
            }
            req => {
                r.get_ref().set_read_timeout(None)?;
                let ws_proto = WsProto::parse(&proto).expect("negotiated ws subprotocol");
                ws_remote(ctx, req, r, w, ws_proto)
            }
        };
    }
    if upgrade == "spdy/3.1" {
        let protos = offered(head.headers.get("x-stream-protocol-version"));
        let want: &[&str] = if matches!(req, Req::Forward { .. }) { &["portforward.k8s.io"] } else { &["v5.channel.k8s.io", "v4.channel.k8s.io"] };
        let Some(proto) = protos.iter().find(|p| want.contains(&p.as_str())).cloned() else {
            respond(&mut w, "403 Forbidden", &format!("no supported protocol version; supported: {}\n", want.join(", ")));
            return Ok(());
        };
        write!(w, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: {proto}\r\n\r\n")?;
        w.flush()?;
        let w2 = w.try_clone()?;
        let close = Box::new(move || {
            let _ = w2.shutdown(Shutdown::Both);
        });
        return match req {
            Req::Forward { pod, ports } => {
                r.get_ref().set_read_timeout(Some(FORWARD_IDLE_TIMEOUT))?;
                spdy_forward(ctx, &pod, &ports, Box::new(r), Box::new(w), close)
            }
            req => {
                // The setup's read timeout goes once the streams are open: an
                // interactive session may be idle for as long as it likes.
                let t = r.get_ref().try_clone()?;
                let untimed = Box::new(move || {
                    let _ = t.set_read_timeout(None);
                });
                spdy_remote(ctx, req, Box::new(r), Box::new(w), close, untimed)
            }
        };
    }
    respond(&mut w, "400 Bad Request", "upgrade to websocket or SPDY/3.1\n");
    Ok(())
}

/// A session's input, bounded: the reader waits while the process does
/// not take its stdin, so the client's socket (TCP) holds it back instead
/// of the daemon's memory.
const INPUT_QUEUE: usize = 4;

fn input_queue() -> (SyncSender<In>, Receiver<In>) {
    mpsc::sync_channel(INPUT_QUEUE)
}

/// What a client sends a remotecommand session.
enum In {
    Stdin(Vec<u8>),
    StdinEnd,
    Resize(u16, u16),
    Gone,
}

/// Where a session's output goes.
trait Wire: Send + Sync {
    fn out(&self, s: Stream, data: &[u8]) -> io::Result<()>;
    /// The output streams end (SPDY: FIN).
    fn end_output(&self);
    /// The status, then the end of the session.
    fn finish(&self, status: Option<&serde_json::Value>);
}

fn parse_resize(b: &[u8]) -> Option<(u16, u16)> {
    let v: serde_json::Value = serde_json::from_slice(b).ok()?;
    Some((v["Height"].as_u64()? as u16, v["Width"].as_u64()? as u16))
}

fn success() -> serde_json::Value {
    json!({"metadata": {}, "status": "Success"})
}

fn failure(message: &str) -> serde_json::Value {
    json!({"metadata": {}, "status": "Failure", "message": message, "reason": "InternalError", "code": 500})
}

fn exit_status(cmd: &[String], code: u32) -> serde_json::Value {
    if code == 0 {
        return success();
    }
    json!({
        "metadata": {},
        "status": "Failure",
        "message": format!("command terminated with non-zero exit code: error executing command {cmd:?}, exit code {code}"),
        "reason": "NonZeroExitCode",
        "details": {"causes": [{"reason": "ExitCode", "message": code.to_string()}]},
    })
}

/// Runs an exec or attach for a client that is connected.
fn remote(ctx: &Arc<Ctx>, req: Req, wire: Arc<dyn Wire>, input: Receiver<In>, client_gone: Arc<AtomicBool>) {
    type Output = Receiver<(Stream, Vec<u8>)>;
    type ExecIds = Option<(String, String, Vec<String>)>;
    let (rx, eid, exec): (Output, String, ExecIds) = match &req {
        Req::Exec { cid, cmd, tty, stdin, stdout, stderr } => {
            let (chan, rx) = Chan::new();
            let s: Arc<dyn crate::daemon::containerd::taskio::Sink> = chan;
            let io = containers::ExecIo { out: stdout.then(|| s.clone()), err: (*stderr && !*tty).then(|| s.clone()), stdin: *stdin, tty: *tty };
            drop(s);
            match containers::exec(ctx, cid, cmd.clone(), io) {
                Ok((cid, xid, eid)) => (rx, eid, Some((cid, xid, cmd.clone()))),
                Err(e) => {
                    wire.finish(Some(&failure(e.message())));
                    return;
                }
            }
        }
        Req::Attach { cid, stdout, stderr, .. } => match containers::attach(ctx, cid) {
            Ok((_, eid, log)) => match log.attach(*stdout, *stderr) {
                Some(rx) => (rx, eid, None),
                None => {
                    wire.finish(Some(&success()));
                    return;
                }
            },
            Err(e) => {
                wire.finish(Some(&failure(e.message())));
                return;
            }
        },
        Req::Forward { .. } => return,
    };
    let stdin_once = match &req {
        Req::Attach { cid, .. } => ctx.cri.store.lock().containers.get(cid).is_some_and(|c| c.stdin_once),
        _ => false,
    };
    // Input: the client's stdin and resizes, to the process.
    let is_exec = exec.is_some();
    let ctx2 = ctx.clone();
    let eid2 = eid.clone();
    let gone2 = client_gone.clone();
    let input_thread = std::thread::Builder::new().name("kiri-cri-stdin".into()).spawn(move || {
        let key = if is_exec { eid2.clone() } else { format!("{}{eid2}", crate::daemon::engine::OWNED_KEY) };
        for m in input {
            match m {
                In::Stdin(d) => {
                    if ctx2.engine.input(&eid2, &d).is_err() {
                        break;
                    }
                    if gone2.load(Ordering::Acquire) {
                        if is_exec || stdin_once {
                            let _ = ctx2.engine.close_stdin(&eid2);
                        }
                        break;
                    }
                }
                In::StdinEnd => {
                    // An attach ends stdin only for a stdin_once container.
                    if is_exec || stdin_once {
                        let _ = ctx2.engine.close_stdin(&eid2);
                    }
                }
                In::Resize(rows, cols) => {
                    let _ = ctx2.engine.resize(&key, rows, cols);
                }
                In::Gone => break,
            }
        }
        if gone2.load(Ordering::Acquire) && (is_exec || stdin_once) {
            let _ = ctx2.engine.close_stdin(&eid2);
        }
    });
    // Output, until the process's output ends.
    let out_wire = wire.clone();
    let output = std::thread::Builder::new().name("kiri-cri-stdout".into()).spawn(move || {
        let mut broken = false;
        for (s, d) in rx {
            if !broken && out_wire.out(s, &d).is_err() {
                broken = true;
            }
        }
    });
    let status = match exec {
        Some((cid, xid, cmd)) => {
            let far = Instant::now() + Duration::from_secs(86_400 * 365);
            let code = tasks::wait_until(NS, &cid, &xid, far).ok().flatten().map_or(255, |e| e.0);
            // Its IO goes with it, which ends the output channel.
            tasks::drop_process(ctx, NS, &cid, &xid);
            Some(exit_status(&cmd, code))
        }
        None => None,
    };
    if let Ok(t) = output {
        let _ = t.join();
    }
    wire.end_output();
    wire.finish(Some(&status.unwrap_or_else(success)));
    drop(input_thread);
}

const WS_REMOTE_PROTOS: &[&str] = &[
    "v5.channel.k8s.io",
    "v4.channel.k8s.io",
    "v3.channel.k8s.io",
    "v2.channel.k8s.io",
    "channel.k8s.io",
    "v4.base64.channel.k8s.io",
    "v3.base64.channel.k8s.io",
    "v2.base64.channel.k8s.io",
    "base64.channel.k8s.io",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WsProto {
    base64: bool,
    v4_status: bool,
    v5_close: bool,
}

impl WsProto {
    fn parse(proto: &str) -> Option<Self> {
        match proto {
            "v5.channel.k8s.io" => Some(Self { base64: false, v4_status: true, v5_close: true }),
            "v4.channel.k8s.io" => Some(Self { base64: false, v4_status: true, v5_close: false }),
            "v3.channel.k8s.io" | "v2.channel.k8s.io" | "channel.k8s.io" => {
                Some(Self { base64: false, v4_status: false, v5_close: false })
            }
            "v4.base64.channel.k8s.io" => Some(Self { base64: true, v4_status: true, v5_close: false }),
            "v3.base64.channel.k8s.io" | "v2.base64.channel.k8s.io" | "base64.channel.k8s.io" => {
                Some(Self { base64: true, v4_status: false, v5_close: false })
            }
            _ => None,
        }
    }
}

fn write_ws_channel(w: &mut dyn Write, proto: WsProto, ch: u8, data: &[u8]) -> io::Result<()> {
    if proto.base64 {
        let enc = ws::base64(data);
        let mut m = Vec::with_capacity(enc.len() + 1);
        m.push(b'0' + ch);
        m.extend_from_slice(enc.as_bytes());
        ws::write_text(w, &m)
    } else {
        let mut m = Vec::with_capacity(data.len() + 1);
        m.push(ch);
        m.extend_from_slice(data);
        ws::write_binary(w, &m)
    }
}

fn decode_ws_in(proto: WsProto, msg: &[u8]) -> Option<(u8, Vec<u8>)> {
    let (&ch, payload) = msg.split_first()?;
    if proto.base64 {
        if !(b'0'..=b'9').contains(&ch) {
            return None;
        }
        let decoded = ws::base64_decode(payload)?;
        Some((ch - b'0', decoded))
    } else {
        Some((ch, payload.to_vec()))
    }
}

fn write_ws_status(w: &mut dyn Write, proto: WsProto, status: Option<&serde_json::Value>) -> io::Result<()> {
    let Some(st) = status else { return Ok(()) };
    if proto.v4_status {
        write_ws_channel(w, proto, 3, st.to_string().as_bytes())
    } else if st.get("status").and_then(|v| v.as_str()) == Some("Success") {
        // Pre-v4 protocols (channel.k8s.io, v2, v3, and their base64 variants)
        // omit channel 3 completely on success and send plain error text on failure.
        Ok(())
    } else {
        let fallback;
        let msg = match st.get("message").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => s,
            _ => {
                fallback = st.to_string();
                &fallback
            }
        };
        write_ws_channel(w, proto, 3, msg.as_bytes())
    }
}

/// WebSocket remotecommand: channels 0 stdin, 1 stdout, 2 stderr, 3
/// error, 4 resize, 255 close (v5).
struct WsWire {
    w: Mutex<TcpStream>,
    proto: WsProto,
}

impl Wire for WsWire {
    fn out(&self, s: Stream, data: &[u8]) -> io::Result<()> {
        let mut w = self.w.lock().unwrap_or_else(|e| e.into_inner());
        write_ws_channel(&mut *w, self.proto, if s == Stream::Stderr { 2 } else { 1 }, data)
    }

    fn end_output(&self) {}

    fn finish(&self, status: Option<&serde_json::Value>) {
        let mut w = self.w.lock().unwrap_or_else(|e| e.into_inner());
        let _ = write_ws_status(&mut *w, self.proto, status);
        let _ = ws::write_close(&mut *w);
        let _ = w.shutdown(Shutdown::Write);
    }
}

fn ws_remote(ctx: &Arc<Ctx>, req: Req, mut r: io::BufReader<TcpStream>, w: TcpStream, proto: WsProto) -> io::Result<()> {
    let wire = Arc::new(WsWire { w: Mutex::new(w.try_clone()?), proto });
    let (tx, rx) = input_queue();
    let client_gone = Arc::new(AtomicBool::new(false));
    let gone_w = client_gone.clone();
    let pong = wire.clone();
    let reader = std::thread::Builder::new().name("kiri-cri-ws".into()).spawn(move || {
        loop {
            match ws::read_msg(&mut r) {
                Ok(ws::Msg::Binary(m)) | Ok(ws::Msg::Text(m)) => {
                    let Some((ch, d)) = decode_ws_in(proto, &m) else { continue };
                    let ev = match ch {
                        0 if !d.is_empty() => In::Stdin(d),
                        4 => match parse_resize(&d) {
                            Some((h, w)) => In::Resize(h, w),
                            None => continue,
                        },
                        255 if proto.v5_close && d.first() == Some(&0) => In::StdinEnd,
                        _ => continue,
                    };
                    if tx.send(ev).is_err() {
                        return;
                    }
                }
                Ok(ws::Msg::Ping(p)) => {
                    let _ = ws::write_pong(&mut *pong.w.lock().unwrap_or_else(|e| e.into_inner()), &p);
                }
                Ok(ws::Msg::Close) | Err(_) => {
                    gone_w.store(true, Ordering::Release);
                    let _ = tx.try_send(In::StdinEnd);
                    let _ = tx.try_send(In::Gone);
                    return;
                }
            }
        }
    })?;
    remote(ctx, req, wire, rx, client_gone);
    let _ = w.shutdown(Shutdown::Both);
    let _ = reader.join();
    Ok(())
}

/// A SPDY connection's writer, shared.
struct SpdyOut(Mutex<spdy::Writer>);

impl SpdyOut {
    fn with<T>(&self, f: impl FnOnce(&mut spdy::Writer) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

struct SpdyWire {
    out: Arc<SpdyOut>,
    stdout: Option<u32>,
    stderr: Option<u32>,
    error: Option<u32>,
    close: Box<dyn Fn() + Send + Sync>,
}

impl Wire for SpdyWire {
    fn out(&self, s: Stream, data: &[u8]) -> io::Result<()> {
        let id = if s == Stream::Stderr { self.stderr } else { self.stdout };
        match id {
            Some(id) => self.out.with(|w| w.data(id, data, false)),
            None => Ok(()),
        }
    }

    fn end_output(&self) {
        for id in [self.stdout, self.stderr].into_iter().flatten() {
            let _ = self.out.with(|w| w.data(id, &[], true));
        }
    }

    fn finish(&self, status: Option<&serde_json::Value>) {
        if let Some(id) = self.error {
            let body = status.map(|st| st.to_string().into_bytes()).unwrap_or_default();
            let _ = self.out.with(|w| w.data(id, &body, true));
        }
        // The client closes the connection once it has read everything;
        // a moment for it before ours goes.
        std::thread::sleep(Duration::from_millis(50));
        let _ = self.out.with(|w| w.goaway(0));
        (self.close)();
    }
}

fn spdy_remote(ctx: &Arc<Ctx>, req: Req, mut r: Box<dyn Read + Send>, w: Box<dyn Write + Send>, close: Box<dyn Fn() + Send + Sync>, untimed: Box<dyn FnOnce()>) -> io::Result<()> {
    let (tty, stdin, stdout, stderr) = match &req {
        Req::Exec { tty, stdin, stdout, stderr, .. } | Req::Attach { tty, stdin, stdout, stderr, .. } => (*tty, *stdin, *stdout, *stderr && !*tty),
        Req::Forward { .. } => return Ok(()),
    };
    let out = Arc::new(SpdyOut(Mutex::new(spdy::Writer::new(w))));
    let mut inf = spdy::Inflater::default();
    let mut ids: HashMap<String, u32> = HashMap::new();
    let need = |ids: &HashMap<String, u32>| {
        ids.contains_key("error") && (!stdin || ids.contains_key("stdin")) && (!stdout || ids.contains_key("stdout")) && (!stderr || ids.contains_key("stderr")) && (!tty || ids.contains_key("resize"))
    };
    let deadline = Instant::now() + SETUP;
    while !need(&ids) {
        if Instant::now() > deadline {
            close();
            return Ok(());
        }
        match spdy::read_frame(&mut *r, &mut inf)? {
            Frame::Syn { stream, headers, .. } => {
                let t = spdy::header(&headers, "streamtype").unwrap_or_default().to_owned();
                if !matches!(t.as_str(), "error" | "stdin" | "stdout" | "stderr" | "resize") || ids.contains_key(&t) {
                    out.with(|w| w.rst(stream, 1))?;
                    continue;
                }
                out.with(|w| w.syn_reply(stream, &[]))?;
                ids.insert(t, stream);
            }
            Frame::Ping(id) => out.with(|w| w.ping(id))?,
            Frame::GoAway => return Ok(()),
            _ => {}
        }
    }
    untimed();
    let stdin_id = ids.get("stdin").copied();
    let resize_id = ids.get("resize").copied();
    let wire = Arc::new(SpdyWire { out: out.clone(), stdout: ids.get("stdout").copied(), stderr: ids.get("stderr").copied(), error: ids.get("error").copied(), close });
    let (tx, rx) = input_queue();
    let client_gone = Arc::new(AtomicBool::new(false));
    let gone_s = client_gone.clone();
    let reader = std::thread::Builder::new().name("kiri-cri-spdy".into()).spawn(move || {
        let mut resize_buf: Vec<u8> = Vec::new();
        let gone = |tx: &SyncSender<In>| {
            gone_s.store(true, Ordering::Release);
            let _ = tx.try_send(In::StdinEnd);
            let _ = tx.try_send(In::Gone);
        };
        loop {
            match spdy::read_frame(&mut *r, &mut inf) {
                Ok(Frame::Data { stream, fin, data }) => {
                    if Some(stream) == stdin_id {
                        if !data.is_empty() && tx.send(In::Stdin(data)).is_err() {
                            return;
                        }
                        if fin {
                            let _ = tx.try_send(In::StdinEnd);
                        }
                    } else if Some(stream) == resize_id {
                        resize_buf.extend_from_slice(&data);
                        // One JSON object a line (Go's json.Encoder).
                        while let Some(i) = resize_buf.iter().position(|&b| b == b'\n') {
                            let line: Vec<u8> = resize_buf.drain(..=i).collect();
                            if let Some((h, w)) = parse_resize(&line) {
                                let _ = tx.try_send(In::Resize(h, w));
                            }
                        }
                        if resize_buf.len() > 4096 {
                            resize_buf.clear();
                        }
                    }
                }
                Ok(Frame::Rst { stream }) if Some(stream) == stdin_id => {
                    let _ = tx.try_send(In::StdinEnd);
                }
                Ok(Frame::Ping(id)) => {
                    let _ = out.with(|w| w.ping(id));
                }
                Ok(Frame::Syn { stream, .. }) => {
                    let _ = out.with(|w| w.rst(stream, 1));
                }
                Ok(Frame::GoAway) | Err(_) => {
                    gone(&tx);
                    return;
                }
                Ok(_) => {}
            }
        }
    })?;
    remote(ctx, req, wire, rx, client_gone);
    let _ = reader.join();
    Ok(())
}

/// Error streams waiting for their data stream, at most, per connection.
const MAX_PENDING_ERRORS: usize = 2 * MAX_FORWARDS;
/// The longest port-forward `requestid` kept.
const MAX_REQUEST_ID: usize = 64;

/// Whether an error stream for `rid` may be kept waiting.
fn error_stream_fits(errors: &HashMap<String, u32>, rid: &str) -> bool {
    rid.len() <= MAX_REQUEST_ID && (errors.contains_key(rid) || errors.len() < MAX_PENDING_ERRORS)
}

/// Per-stream outbound write buffer cap for port-forward (4 MiB): large enough
/// for fast localhost bursts without false drops, bounded so a stalled backend
/// never grows memory without bound or blocks other SPDY streams.
const MAX_FORWARD_WRITE_BYTES: usize = 4 * 1024 * 1024;

enum ForwardChunk {
    Data(Vec<u8>),
    Fin,
}

#[derive(Default)]
struct ForwardQueue {
    chunks: VecDeque<ForwardChunk>,
    queued_bytes: usize,
    closed: bool,
}

/// Non-blocking outbound writer for one port-forward stream: the SPDY reader
/// thread only enqueues chunks in memory, while a per-stream writer thread
/// drains them to the pod socket so a stalled backend cannot head-of-line block
/// sibling streams or SPDY pings.
struct ForwardWriter {
    file: Arc<std::fs::File>,
    queue: Arc<(Mutex<ForwardQueue>, Condvar)>,
}

impl ForwardWriter {
    fn spawn(file: std::fs::File) -> io::Result<Self> {
        let file = Arc::new(file);
        let queue = Arc::new((Mutex::new(ForwardQueue::default()), Condvar::new()));
        let (f2, q2) = (file.clone(), queue.clone());
        std::thread::Builder::new().name("kiri-cri-fwd-w".into()).spawn(move || {
            let (lock, cv) = &*q2;
            loop {
                let item = {
                    let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if let Some(c) = q.chunks.pop_front() {
                            if let ForwardChunk::Data(ref d) = c {
                                q.queued_bytes = q.queued_bytes.saturating_sub(d.len());
                            }
                            break Some(c);
                        }
                        if q.closed {
                            break None;
                        }
                        q = cv.wait(q).unwrap_or_else(|e| e.into_inner());
                    }
                };
                match item {
                    None => break,
                    Some(ForwardChunk::Data(data)) => {
                        if (&*f2).write_all(&data).is_err() {
                            let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
                            q.closed = true;
                            q.chunks.clear();
                            q.queued_bytes = 0;
                            // SAFETY: shutdown on a socket kept alive by `f2`.
                            unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&*f2), libc::SHUT_RDWR) };
                            break;
                        }
                    }
                    Some(ForwardChunk::Fin) => {
                        // SAFETY: shutdown on a socket kept alive by `f2`.
                        unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&*f2), libc::SHUT_WR) };
                        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
                        q.closed = true;
                        break;
                    }
                }
            }
        })?;
        Ok(Self { file, queue })
    }

    fn enqueue(&self, data: Vec<u8>, fin: bool) -> Result<(), ()> {
        let (lock, cv) = &*self.queue;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        if q.closed {
            return Err(());
        }
        if !data.is_empty() {
            if q.queued_bytes.saturating_add(data.len()) > MAX_FORWARD_WRITE_BYTES {
                q.closed = true;
                q.chunks.clear();
                q.queued_bytes = 0;
                cv.notify_one();
                drop(q);
                // SAFETY: shutdown on a socket kept alive by `self.file`.
                unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&*self.file), libc::SHUT_RDWR) };
                return Err(());
            }
            q.queued_bytes += data.len();
            q.chunks.push_back(ForwardChunk::Data(data));
        }
        if fin {
            q.chunks.push_back(ForwardChunk::Fin);
        }
        cv.notify_one();
        Ok(())
    }

    fn abort(&self) {
        let (lock, cv) = &*self.queue;
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        q.closed = true;
        q.chunks.clear();
        q.queued_bytes = 0;
        cv.notify_one();
        drop(q);
        // SAFETY: shutdown on a socket kept alive by `self.file`.
        unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&*self.file), libc::SHUT_RDWR) };
    }
}

/// Port-forward over SPDY: a pair of streams (error, data) per request,
/// each data stream a TCP connection to the pod's port, through the
/// guest's relay (`Engine::relay_to`).
fn spdy_forward(ctx: &Arc<Ctx>, pod: &str, ports: &[i32], mut r: Box<dyn Read + Send>, w: Box<dyn Write + Send>, close: Box<dyn Fn() + Send + Sync>) -> io::Result<()> {
    let (ip, host_network): ([u8; 4], bool) = {
        let recs = ctx.cri.store.lock();
        match recs.pods.get(pod) {
            Some(p) if p.host_network() => ([127, 0, 0, 1], true),
            Some(p) => (p.ip.parse::<std::net::Ipv4Addr>().map(|a| a.octets()).unwrap_or([127, 0, 0, 1]), false),
            None => {
                close();
                return Ok(());
            }
        }
    };
    let out = Arc::new(SpdyOut(Mutex::new(spdy::Writer::new(w))));
    let mut inf = spdy::Inflater::default();
    // requestID → error stream id; data stream id → its non-blocking writer.
    let mut errors: HashMap<String, u32> = HashMap::new();
    let conns: Arc<Mutex<HashMap<u32, ForwardWriter>>> = Arc::default();
    let live = Arc::new(AtomicUsize::new(0));
    while let Ok(f) = spdy::read_frame(&mut *r, &mut inf) {
        match f {
            Frame::Syn { stream, headers, .. } => {
                let t = spdy::header(&headers, "streamtype").unwrap_or_default();
                let port: Option<u16> = spdy::header(&headers, "port").and_then(|p| p.parse().ok()).filter(|p| *p > 0);
                let rid = spdy::header(&headers, "requestid").unwrap_or_default().to_owned();
                let Some(port) = port.filter(|p| ports.is_empty() || ports.contains(&i32::from(*p))) else {
                    out.with(|w| w.rst(stream, 1))?;
                    continue;
                };
                // Error streams wait for their data stream; a client that
                // sends only error streams must not grow the map without
                // bound (review 2 #9).
                if t == "error" && !error_stream_fits(&errors, &rid) {
                    out.with(|w| w.rst(stream, 1))?;
                    continue;
                }
                out.with(|w| w.syn_reply(stream, &[]))?;
                match t {
                    "error" => {
                        errors.insert(rid, stream);
                    }
                    "data" => {
                        let err_id = errors.remove(&rid);
                        let slot = match ForwardSlot::take() {
                            Some(s) if live.load(Ordering::Relaxed) < MAX_FORWARDS => s,
                            _ => {
                                fail_forward(&out, err_id, stream, "too many port-forward streams");
                                continue;
                            }
                        };
                        // Piece 3x: in Linux node mode, dial inside the pod's
                        // pinned netns from a short-lived setns thread (or
                        // 127.0.0.1 for hostNetwork). Desktop/VM keeps relay_to.
                        #[cfg(target_os = "linux")]
                        let dialed: io::Result<(std::fs::File, Option<kiri_vmm::VsockStream>)> = if crate::node::node_mode() {
                            let fd_res = if host_network {
                                crate::daemon::netns::dial_tcp_host(port, Duration::from_secs(10))
                            } else {
                                let pin = crate::daemon::netns::pod_pin_path(pod);
                                crate::daemon::netns::dial_tcp_in_pin(&pin, port, Duration::from_secs(10))
                            };
                            fd_res.map(|fd| (std::fs::File::from(fd), None))
                        } else {
                            ctx.engine.relay_to(ip, port).and_then(|s| {
                                let f = s.fd.try_clone().map(std::fs::File::from)?;
                                Ok((f, Some(s)))
                            })
                        };
                        #[cfg(not(target_os = "linux"))]
                        let dialed: io::Result<(std::fs::File, Option<kiri_vmm::VsockStream>)> = {
                            let _ = host_network;
                            ctx.engine.relay_to(ip, port).and_then(|s| {
                                let f = s.fd.try_clone().map(std::fs::File::from)?;
                                Ok((f, Some(s)))
                            })
                        };
                        let (file, relay) = match dialed {
                            Ok(v) => v,
                            Err(e) => {
                                fail_forward(&out, err_id, stream, &format!("error forwarding port {port} to pod {pod}: {e}"));
                                continue;
                            }
                        };
                        let Ok(writer_file) = file.try_clone() else { continue };
                        let Ok(fw) = ForwardWriter::spawn(writer_file) else {
                            fail_forward(&out, err_id, stream, "cannot spawn port-forward writer");
                            continue;
                        };
                        conns.lock().unwrap_or_else(|e| e.into_inner()).insert(stream, fw);
                        live.fetch_add(1, Ordering::Relaxed);
                        let (out2, conns2, live2) = (out.clone(), conns.clone(), live.clone());
                        let _ = std::thread::Builder::new().name("kiri-cri-forward".into()).spawn(move || {
                            let _keep = (relay, slot);
                            let mut file = file;
                            let mut buf = vec![0u8; 32 * 1024];
                            loop {
                                match file.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if out2.with(|w| w.data(stream, &buf[..n], false)).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = out2.with(|w| w.data(stream, &[], true));
                            if let Some(e) = err_id {
                                let _ = out2.with(|w| w.data(e, &[], true));
                            }
                            if let Some(fw) = conns2.lock().unwrap_or_else(|e| e.into_inner()).remove(&stream) {
                                fw.abort();
                            }
                            live2.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    _ => {
                        out.with(|w| w.rst(stream, 1))?;
                    }
                }
            }
            Frame::Data { stream, fin, data } => {
                let overflow = {
                    let mut c = conns.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(fw) = c.get(&stream) {
                        if fw.enqueue(data, fin).is_err() {
                            c.remove(&stream);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if overflow {
                    let _ = out.with(|w| w.rst(stream, 1));
                }
            }
            Frame::Rst { stream } => {
                if let Some(fw) = conns.lock().unwrap_or_else(|e| e.into_inner()).remove(&stream) {
                    fw.abort();
                }
            }
            Frame::Ping(id) => out.with(|w| w.ping(id))?,
            Frame::GoAway => break,
            Frame::Other => {}
        }
    }
    for (_, fw) in conns.lock().unwrap_or_else(|e| e.into_inner()).drain() {
        fw.abort();
    }
    close();
    Ok(())
}

fn fail_forward(out: &SpdyOut, err_id: Option<u32>, data_id: u32, msg: &str) {
    if let Some(e) = err_id {
        let _ = out.with(|w| w.data(e, msg.as_bytes(), true));
    }
    let _ = out.with(|w| w.data(data_id, &[], true));
}

/// SPDY tunnelled in WebSocket binary messages (port-forward over
/// WebSocket): a reader of the messages' bytes, a writer that sends each
/// write as a message.
fn ws_tunnel(r: io::BufReader<TcpStream>, w: TcpStream) -> (WsWriter, WsReader) {
    let w = Arc::new(Mutex::new(w));
    (WsWriter(w.clone()), WsReader { r, buf: Vec::new(), at: 0, w })
}

struct WsWriter(Arc<Mutex<TcpStream>>);

impl Write for WsWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        ws::write_binary(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()), b)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct WsReader {
    r: io::BufReader<TcpStream>,
    buf: Vec<u8>,
    at: usize,
    w: Arc<Mutex<TcpStream>>,
}

impl Read for WsReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at >= self.buf.len() {
            match ws::read_msg(&mut self.r)? {
                ws::Msg::Binary(b) | ws::Msg::Text(b) => {
                    self.buf = b;
                    self.at = 0;
                }
                ws::Msg::Ping(p) => {
                    ws::write_pong(&mut *self.w.lock().unwrap_or_else(|e| e.into_inner()), &p)?;
                }
                ws::Msg::Close => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_port_forward_error_streams_are_capped() {
        let mut errors = HashMap::new();
        for i in 0..MAX_PENDING_ERRORS {
            assert!(error_stream_fits(&errors, &i.to_string()));
            errors.insert(i.to_string(), i as u32);
        }
        assert!(!error_stream_fits(&errors, "one-more"), "the errors map grows without bound");
        assert!(error_stream_fits(&errors, "0"), "a known request id is replaced, not refused");
        assert!(!error_stream_fits(&HashMap::new(), &"r".repeat(MAX_REQUEST_ID + 1)));
    }

    #[test]
    fn exit_status_says_the_code() {
        let s = exit_status(&["false".into()], 3);
        assert_eq!(s["reason"], "NonZeroExitCode");
        assert_eq!(s["details"]["causes"][0]["message"], "3");
        assert_eq!(exit_status(&[], 0)["status"], "Success");
    }

    #[test]
    fn flags() {
        assert!(check_flags(false, false, false, false).is_err());
        assert!(check_flags(true, true, true, true).is_err());
        assert!(check_flags(true, true, false, true).is_ok());
    }

    #[test]
    fn a_slow_request_head_runs_out_of_time() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let drip = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            for _ in 0..40 {
                if c.write_all(b"G").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let (s, _) = l.accept().unwrap();
        let mut r = io::BufReader::new(s);
        let t0 = Instant::now();
        let e = read_head(&mut r, t0 + Duration::from_millis(800)).err().expect("a head that never ends");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < Duration::from_secs(2));
        drop(r);
        let _ = drip.join();
    }

    #[test]
    fn a_request_head_is_read() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(b"GET /exec/tok?x=1 HTTP/1.1\r\nUpgrade: websocket\r\nX-A: 1\r\nx-a: 2\r\n\r\nrest").unwrap();
            std::thread::sleep(Duration::from_millis(500));
        });
        let (s, _) = l.accept().unwrap();
        let mut r = io::BufReader::new(s);
        let h = read_head(&mut r, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(h.path, "/exec/tok");
        assert_eq!(h.headers["upgrade"], "websocket");
        assert_eq!(h.headers["x-a"], "1, 2");
        let mut rest = [0u8; 4];
        r.read_exact(&mut rest).unwrap();
        assert_eq!(&rest, b"rest");
    }

    #[test]
    fn port_forwards_are_capped_across_connections() {
        let slots: Vec<ForwardSlot> = std::iter::from_fn(ForwardSlot::take).take(MAX_FORWARDS_TOTAL + 1).collect();
        assert_eq!(slots.len(), MAX_FORWARDS_TOTAL);
        assert!(ForwardSlot::take().is_none());
        drop(slots);
        assert!(ForwardSlot::take().is_some());
    }

    #[test]
    fn stdin_queue_is_bounded() {
        let (tx, _rx) = input_queue();
        let mut queued = 0;
        while tx.try_send(In::Stdin(vec![0; 1 << 20])).is_ok() {
            queued += 1;
            assert!(queued <= INPUT_QUEUE, "stdin queued without bound");
        }
        assert_eq!(queued, INPUT_QUEUE);
    }

    #[test]
    fn ws_subprotocols_handle_pre_v4_and_base64() {
        let v5 = WsProto::parse("v5.channel.k8s.io").unwrap();
        assert!(!v5.base64 && v5.v4_status && v5.v5_close);
        let v4 = WsProto::parse("v4.channel.k8s.io").unwrap();
        assert!(!v4.base64 && v4.v4_status && !v4.v5_close);
        let v1 = WsProto::parse("channel.k8s.io").unwrap();
        assert!(!v1.base64 && !v1.v4_status && !v1.v5_close);
        let b64_v1 = WsProto::parse("base64.channel.k8s.io").unwrap();
        assert!(b64_v1.base64 && !b64_v1.v4_status && !b64_v1.v5_close);
        let b64_v4 = WsProto::parse("v4.base64.channel.k8s.io").unwrap();
        assert!(b64_v4.base64 && b64_v4.v4_status && !b64_v4.v5_close);
        assert!(WsProto::parse("unknown.proto").is_none());

        // Pre-v4 channel.k8s.io sends NO channel 3 frame on Success.
        let mut buf = Vec::new();
        write_ws_status(&mut buf, v1, Some(&success())).unwrap();
        assert!(buf.is_empty(), "channel.k8s.io must not send a status frame on success");

        // Pre-v4 channel.k8s.io sends plain message text on channel 3 on failure.
        let mut buf = Vec::new();
        let err = exit_status(&["false".into()], 2);
        write_ws_status(&mut buf, v1, Some(&err)).unwrap();
        // Server frame: 0x82 (FIN + binary), length, 0x03 (channel 3), message bytes.
        assert_eq!(buf[0], 0x82);
        let payload = &buf[2..];
        assert_eq!(payload[0], 3);
        let text = std::str::from_utf8(&payload[1..]).unwrap();
        assert!(text.contains("exit code 2"), "unexpected error text: {text}");
        assert!(!text.starts_with('{'), "pre-v4 error must be plain text, not JSON");

        // v4.channel.k8s.io sends JSON status on channel 3 on Success.
        let mut buf = Vec::new();
        write_ws_status(&mut buf, v4, Some(&success())).unwrap();
        assert_eq!(buf[0], 0x82);
        let payload = &buf[2..];
        assert_eq!(payload[0], 3);
        let st: serde_json::Value = serde_json::from_slice(&payload[1..]).unwrap();
        assert_eq!(st["status"], "Success");

        // base64.channel.k8s.io encodes Text frames with ASCII channel digit + base64.
        let mut buf = Vec::new();
        write_ws_channel(&mut buf, b64_v1, 1, b"hello").unwrap();
        assert_eq!(buf[0], 0x81);
        assert_eq!(&buf[2..], b"1aGVsbG8=");
        assert_eq!(decode_ws_in(b64_v1, b"0aGVsbG8="), Some((0, b"hello".to_vec())));
        assert_eq!(decode_ws_in(b64_v1, b"4eyJXaWR0aCI6ODAsIkhlaWdodCI6MjR9"), Some((4, br#"{"Width":80,"Height":24}"#.to_vec())));
        assert_eq!(decode_ws_in(b64_v1, b"x==="), None);
    }

    #[test]
    fn resize_json() {
        assert_eq!(parse_resize(br#"{"Width":80,"Height":24}"#), Some((24, 80)));
        assert_eq!(parse_resize(b"x"), None);
    }

    #[test]
    fn forward_writer_does_not_block_on_stalled_peer_and_caps_buffer() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        // Hold the peer socket open without ever reading from it so the kernel
        // send buffer fills and blocks the writer thread.
        let _stalled_peer = l.accept().unwrap().0;
        let file = std::fs::File::from(std::os::fd::OwnedFd::from(client));
        let fw = ForwardWriter::spawn(file).unwrap();

        let t0 = Instant::now();
        let mut overflowed = false;
        // Blast 64 KiB chunks well past TCP buffer + MAX_FORWARD_WRITE_BYTES:
        // enqueue must stay non-blocking and return Err(()) once capped.
        for _ in 0..256 {
            if fw.enqueue(vec![0x55; 64 * 1024], false).is_err() {
                overflowed = true;
                break;
            }
        }
        assert!(overflowed, "stalled ForwardWriter must fail closed once its queue cap is exceeded");
        assert!(t0.elapsed() < Duration::from_secs(2), "enqueue blocked on stalled socket: {:?}", t0.elapsed());
        fw.abort();
    }
}

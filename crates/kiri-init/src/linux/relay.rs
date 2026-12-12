//! Port forwarding, guest side: the host opens a vsock stream per client
//! connection, sends `ip[4] port[2]`, and the agent relays bytes between it
//! and a TCP connection to that address. Non-blocking, from the agent's poll
//! loop, with bounded buffers in each direction.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use super::sys;

/// vsock port the agent accepts forwarded connections on.
pub const PORT: u32 = 1025;
/// Forwarded UDP: the same header, then datagrams framed as `u16 len | bytes`
/// both ways on one stream per client address.
pub const UDP_PORT: u32 = 1029;
/// Forwarded TCP as on `PORT`, but what the container sends comes back
/// framed as `u32 len | bytes`, and an empty frame is its end. The Mac
/// side learns the end from that frame, not from the stream's half-close:
/// Virtualization.framework drops a guest's vsock half-close that follows
/// data too closely (a few in a thousand under concurrent connections), and
/// the client then waits for an end that never comes.
pub const FRAMED_PORT: u32 = 1030;
/// Largest UDP payload.
const MAX_DATAGRAM: usize = 65_507;
const BUF: usize = 64 * 1024;

pub fn listen() -> io::Result<OwnedFd> {
    listen_vsock(PORT)
}

/// A non-blocking listener on `port` (vsock, or a unix socket on a Linux host).
pub fn listen_vsock(port: u32) -> io::Result<OwnedFd> {
    super::transport::listen(port)
}

/// One direction of a relay.
struct Pipe {
    buf: Vec<u8>,
    /// The reading side reached EOF; once `buf` drains, shut the writer.
    eof: bool,
    shut: bool,
}

impl Pipe {
    fn new() -> Pipe {
        Pipe { buf: Vec::with_capacity(BUF), eof: false, shut: false }
    }
}

pub struct Relay {
    host: OwnedFd,
    target: Option<OwnedFd>,
    connected: bool,
    header: Vec<u8>,
    /// host → container, container → host.
    up: Pipe,
    down: Pipe,
    pub dead: bool,
    udp: bool,
    /// The container's bytes go to the host in frames (`FRAMED_PORT`).
    framed: bool,
}

pub fn listen_udp() -> io::Result<OwnedFd> {
    listen_vsock(UDP_PORT)
}

/// A forwarded UDP client: datagrams to and from `ip:port` in a container.
pub fn accept_udp(listener: &OwnedFd) -> Option<Relay> {
    accept(listener).map(|r| Relay { udp: true, ..r })
}

pub fn listen_framed() -> io::Result<OwnedFd> {
    listen_vsock(FRAMED_PORT)
}

/// A forwarded TCP client whose replies go back framed.
pub fn accept_framed(listener: &OwnedFd) -> Option<Relay> {
    accept(listener).map(|r| Relay { framed: true, ..r })
}

pub fn accept(listener: &OwnedFd) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let host = unsafe { OwnedFd::from_raw_fd(fd) };
    Some(Relay { host, target: None, connected: false, header: Vec::with_capacity(6), up: Pipe::new(), down: Pipe::new(), dead: false, udp: false, framed: false })
}

fn read_into(fd: RawFd, buf: &mut Vec<u8>, max: usize) -> io::Result<usize> {
    let start = buf.len();
    let room = max - start;
    if room == 0 {
        return Ok(1); // not EOF; just full
    }
    buf.resize(start + room, 0);
    // SAFETY: reading into the spare part of a buffer we own.
    let n = unsafe { libc::read(fd, buf[start..].as_mut_ptr().cast(), room) };
    if n < 0 {
        buf.truncate(start);
        return Err(io::Error::last_os_error());
    }
    buf.truncate(start + n as usize);
    Ok(n as usize)
}

/// `read_into` as one frame for the host: `u32 len | bytes`. EOF adds the
/// empty frame that ends the stream.
fn read_frame_into(fd: RawFd, buf: &mut Vec<u8>, max: usize) -> io::Result<usize> {
    let start = buf.len();
    if max <= start + 4 {
        return Ok(1); // not EOF; just full
    }
    buf.resize(max, 0);
    // SAFETY: reading into the spare part of a buffer we own, after the frame's length.
    let n = unsafe { libc::read(fd, buf[start + 4..].as_mut_ptr().cast(), max - start - 4) };
    if n < 0 {
        buf.truncate(start);
        return Err(io::Error::last_os_error());
    }
    buf[start..start + 4].copy_from_slice(&(n as u32).to_be_bytes());
    buf.truncate(start + 4 + n as usize);
    Ok(n as usize)
}

fn write_from(fd: RawFd, buf: &mut Vec<u8>) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    // SAFETY: writing from a buffer we own.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.drain(..n as usize);
    Ok(())
}

fn would_block(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINPROGRESS))
}

impl Relay {
    /// (fd, events) pairs to poll for this relay.
    pub fn interest(&self, out: &mut Vec<libc::pollfd>) {
        let host_ev = if self.target.is_none() || (!self.up.eof && self.up.buf.len() < BUF) { libc::POLLIN } else { 0 }
            | if self.down.buf.is_empty() { 0 } else { libc::POLLOUT };
        out.push(libc::pollfd { fd: self.host.as_raw_fd(), events: host_ev, revents: 0 });
        if let (Some(t), true) = (&self.target, self.udp) {
            out.push(libc::pollfd { fd: t.as_raw_fd(), events: libc::POLLIN, revents: 0 });
            return;
        }
        if let Some(t) = &self.target {
            let ev = if !self.connected {
                libc::POLLOUT
            } else {
                (if !self.down.eof && self.down.buf.len() < BUF { libc::POLLIN } else { 0 })
                    | if self.up.buf.is_empty() { 0 } else { libc::POLLOUT }
            };
            out.push(libc::pollfd { fd: t.as_raw_fd(), events: ev, revents: 0 });
        }
    }

    pub fn owns(&self, fd: RawFd) -> bool {
        self.host.as_raw_fd() == fd || self.target.as_ref().is_some_and(|t| t.as_raw_fd() == fd)
    }

    /// Makes progress after poll; marks the relay dead when it is finished.
    pub fn step(&mut self) {
        if let Err(e) = self.try_step() {
            if !would_block(&e) {
                self.dead = true;
            }
        }
        if self.up.shut && self.down.shut {
            self.dead = true;
        }
    }

    fn try_step(&mut self) -> io::Result<()> {
        if self.target.is_none() {
            // The header: where to connect.
            let need = 6 - self.header.len();
            let mut b = [0u8; 6];
            // SAFETY: reading into a local buffer.
            let n = unsafe { libc::read(self.host.as_raw_fd(), b.as_mut_ptr().cast(), need) };
            if n == 0 {
                self.dead = true;
                return Ok(());
            }
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            self.header.extend_from_slice(&b[..n as usize]);
            if self.header.len() < 6 {
                return Ok(());
            }
            let ip: [u8; 4] = self.header[..4].try_into().expect("4");
            let port = u16::from_be_bytes([self.header[4], self.header[5]]);
            if self.udp {
                self.target = Some(connect_udp(ip, port)?);
                self.connected = true;
            } else {
                self.target = Some(connect(ip, port)?);
            }
            return Ok(());
        }
        if self.udp {
            let target = self.target.as_ref().expect("checked").as_raw_fd();
            return udp_step(self.host.as_raw_fd(), target, &mut self.up, &mut self.down);
        }
        let target = self.target.as_ref().expect("checked").as_raw_fd();
        if !self.connected {
            let mut err: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as u32;
            // SAFETY: reading SO_ERROR into a local int.
            unsafe { libc::getsockopt(target, libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len) };
            if err == libc::EINPROGRESS || err == libc::EALREADY {
                return Ok(());
            }
            if err != 0 {
                self.dead = true; // refused: the client sees its connection close
                return Ok(());
            }
            // Writable without error means connected; one quick probe tells
            // a still-pending connect apart.
            // SAFETY: plain getpeername into a local buffer.
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut sl = std::mem::size_of::<libc::sockaddr_in>() as u32;
            if unsafe { libc::getpeername(target, (&mut sa as *mut libc::sockaddr_in).cast(), &mut sl) } != 0 {
                return Ok(());
            }
            self.connected = true;
        }
        let host = self.host.as_raw_fd();
        pump(host, target, &mut self.up, false)?;
        pump(target, host, &mut self.down, self.framed)?;
        Ok(())
    }
}

/// Moves bytes from `from` to `to` through `pipe`, passing EOF on as a
/// half-close once everything read has been written.
fn pump(from: RawFd, to: RawFd, pipe: &mut Pipe, framed: bool) -> io::Result<()> {
    if !pipe.eof && pipe.buf.len() < BUF {
        let read = if framed { read_frame_into(from, &mut pipe.buf, BUF) } else { read_into(from, &mut pipe.buf, BUF) };
        match read {
            Ok(0) => pipe.eof = true,
            Ok(_) => {}
            Err(e) if would_block(&e) => {}
            Err(e) => return Err(e),
        }
    }
    match write_from(to, &mut pipe.buf) {
        Ok(()) => {}
        Err(e) if would_block(&e) => {}
        Err(e) => return Err(e),
    }
    if pipe.eof && pipe.buf.is_empty() && !pipe.shut {
        // SAFETY: half-closing a socket we own.
        unsafe { libc::shutdown(to, libc::SHUT_WR) };
        pipe.shut = true;
    }
    Ok(())
}

/// Frames from the host become datagrams; datagrams become frames. A full
/// socket buffer drops datagrams, as UDP may.
fn udp_step(host: RawFd, target: RawFd, up: &mut Pipe, down: &mut Pipe) -> io::Result<()> {
    if !up.eof && up.buf.len() < BUF {
        match read_into(host, &mut up.buf, BUF) {
            Ok(0) => up.eof = true,
            Ok(_) => {}
            Err(e) if would_block(&e) => {}
            Err(e) => return Err(e),
        }
    }
    while up.buf.len() >= 2 {
        let len = u16::from_be_bytes([up.buf[0], up.buf[1]]) as usize;
        // A frame that can never fit the buffer would stop the relay for
        // good: it ends the session instead.
        if 2 + len > BUF {
            up.shut = true;
            down.shut = true;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a datagram frame longer than the relay's buffer"));
        }
        if up.buf.len() < 2 + len {
            break;
        }
        // SAFETY: sending from a buffer we own on a connected socket.
        unsafe { libc::send(target, up.buf[2..].as_ptr().cast(), len, libc::MSG_DONTWAIT) };
        up.buf.drain(..2 + len);
    }
    if up.eof {
        // The host ended the session (idle, or the client went away).
        up.shut = true;
        down.shut = true;
        return Ok(());
    }
    let mut d = [0u8; MAX_DATAGRAM];
    while down.buf.len() + 2 + MAX_DATAGRAM <= BUF * 2 {
        // SAFETY: receiving into a local buffer.
        let n = unsafe { libc::recv(target, d.as_mut_ptr().cast(), d.len(), libc::MSG_DONTWAIT) };
        if n < 0 {
            break; // EAGAIN, or ECONNREFUSED from an ICMP: nothing to pass on
        }
        down.buf.extend_from_slice(&(n as u16).to_be_bytes());
        down.buf.extend_from_slice(&d[..n as usize]);
    }
    match write_from(host, &mut down.buf) {
        Ok(()) => Ok(()),
        Err(e) if would_block(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

fn connect_udp(ip: [u8; 4], port: u16) -> io::Result<OwnedFd> {
    // SAFETY: plain socket setup; the fd is owned immediately.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from_ne_bytes(ip);
        sys::check(libc::connect(sock.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) as _, "connect")?;
        Ok(sock)
    }
}

fn connect(ip: [u8; 4], port: u16) -> io::Result<OwnedFd> {
    // SAFETY: plain non-blocking connect; the fd is owned immediately.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let one: libc::c_int = 1;
        libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NODELAY, (&one as *const libc::c_int).cast(), 4);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from_ne_bytes(ip);
        let r = libc::connect(sock.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32);
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(e);
            }
        }
        Ok(sock)
    }
}

/// The reverse direction, for `host.docker.internal` and loopback-published
/// ports: TCP connections a container makes to the reserved host address or
/// (from the VM itself) to a port published on the Mac's loopback (`127.0.0.1`
/// or `::1`) are redirected here. Dual-stack (`[::]` with `IPV6_V6ONLY = 0`),
/// falling back to `AF_INET` only if the kernel has no IPv6.
pub fn listen_host_bound(port: u16) -> io::Result<OwnedFd> {
    // SAFETY: plain socket setup; the fd is owned immediately.
    unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        if fd >= 0 {
            let sock = OwnedFd::from_raw_fd(fd as RawFd);
            let zero: libc::c_int = 0;
            sys::check(libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, (&zero as *const libc::c_int).cast(), 4) as _, "v6only")?;
            let one: libc::c_int = 1;
            libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&one as *const libc::c_int).cast(), 4);
            let mut a: libc::sockaddr_in6 = std::mem::zeroed();
            a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            a.sin6_port = port.to_be();
            sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_in6).cast(), std::mem::size_of::<libc::sockaddr_in6>() as u32) as _, "bind")?;
            sys::check(libc::listen(sock.as_raw_fd(), 128) as _, "listen")?;
            return Ok(sock);
        }
        let fd = sys::check(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let one: libc::c_int = 1;
        libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&one as *const libc::c_int).cast(), 4);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) as _, "bind")?;
        sys::check(libc::listen(sock.as_raw_fd(), 128) as _, "listen")?;
        Ok(sock)
    }
}

/// The host side listens on this vsock port for host-bound connections.
pub const HOST_VSOCK_PORT: u32 = 1026;
/// The host side listens on this vsock port for outbound TCP connections
/// redirected from containers (split-tunnel VPN routes, network extensions).
pub const EGRESS_VSOCK_PORT: u32 = kiri_proto::EGRESS_TCP_PORT;

/// Whether a redirected container connection's original destination may be
/// sent to the host egress dialer: never loopback, unspecified, link-local,
/// multicast/reserved, port 0, or `host.docker.internal` (which has its own
/// listener).
pub fn egress_dst_allowed(ip: [u8; 4], port: u16, host_addr: [u8; 4]) -> bool {
    port != 0
        && ip[0] != 0
        && ip[0] != 127
        && !(ip[0] == 169 && ip[1] == 254)
        && ip[0] < 224
        && ip != host_addr
}

/// Accepts one connection redirected by an egress route rule, reads the
/// original IPv4 destination and port via `SO_ORIGINAL_DST`, dials the host on
/// `EGRESS_VSOCK_PORT` with `ip[4] port[2]`, and returns a relay between the
/// two. Direct connections not redirected by netfilter are dropped by
/// `host_relay_guard` in the input chain and rejected here if their
/// destination is local or forbidden.
pub fn accept_egress_with(
    listener: &OwnedFd,
    host_addr: [u8; 4],
    dial: impl FnOnce() -> io::Result<OwnedFd>,
) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: setting TCP_NODELAY on a stream socket we own.
    unsafe {
        libc::setsockopt(
            client.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int).cast(),
            4,
        );
    }
    // SAFETY: SO_ORIGINAL_DST fills a sockaddr_in with the pre-redirect destination.
    let (ip, port) = unsafe {
        let mut dst: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        const SO_ORIGINAL_DST: libc::c_int = 80;
        if libc::getsockopt(
            client.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut dst as *mut libc::sockaddr_in).cast(),
            &mut len,
        ) != 0
        {
            return Some(Relay::dead_one(client));
        }
        let mut local: libc::sockaddr_in = std::mem::zeroed();
        let mut local_len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        if libc::getsockname(
            listener.as_raw_fd(),
            (&mut local as *mut libc::sockaddr_in).cast(),
            &mut local_len,
        ) == 0
            && dst.sin_port == local.sin_port
            && (dst.sin_addr.s_addr == local.sin_addr.s_addr || local.sin_addr.s_addr == 0)
        {
            // A direct non-redirected connection to the listener's own port has
            // SO_ORIGINAL_DST equal to the socket's local endpoint; reject it
            // if the port matches and the IP is one of this machine's own.
            let mut own: libc::sockaddr_in = std::mem::zeroed();
            let mut own_len = std::mem::size_of::<libc::sockaddr_in>() as u32;
            if libc::getsockname(
                client.as_raw_fd(),
                (&mut own as *mut libc::sockaddr_in).cast(),
                &mut own_len,
            ) == 0
                && dst.sin_addr.s_addr == own.sin_addr.s_addr
            {
                return Some(Relay::dead_one(client));
            }
        }
        (dst.sin_addr.s_addr.to_ne_bytes(), u16::from_be(dst.sin_port))
    };
    if !egress_dst_allowed(ip, port, host_addr) {
        return Some(Relay::dead_one(client));
    }
    let Ok(host) = dial() else {
        return Some(Relay::dead_one(client));
    };
    let mut header = [ip[0], ip[1], ip[2], ip[3], 0, 0];
    header[4..].copy_from_slice(&port.to_be_bytes());
    // SAFETY: a 6-byte write to a just-connected stream; the socket buffer is empty.
    if unsafe { libc::write(host.as_raw_fd(), header.as_ptr().cast(), 6) } != 6 {
        return Some(Relay::dead_one(client));
    }
    if sys::set_nonblocking(host.as_raw_fd()).is_err() {
        return Some(Relay::dead_one(client));
    }
    Some(Relay {
        host,
        target: Some(client),
        connected: true,
        header: Vec::new(),
        up: Pipe::new(),
        down: Pipe::new(),
        dead: false,
        udp: false,
        framed: false,
    })
}

/// Accepts one redirected connection, finds the port the container meant,
/// dials the Mac and returns a relay between the two. Only connections that
/// were redirected from `host_addr`, or from 127.0.0.1 / ::1 on another port
/// (a port published on the Mac's loopback, which only the VM's own output
/// chain redirects), are relayed: one made to the listener directly (from
/// the LAN, or from a `--network host` container dialling `127.0.0.1:relay_port`
/// or `[::1]:relay_port`) would reach the host's loopback.
pub fn accept_host_bound_with(
    listener: &OwnedFd,
    host_addr: [u8; 4],
    relay_port: u16,
    dial: impl FnOnce() -> io::Result<OwnedFd>,
) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let Some(port) = original_dst_port(client.as_raw_fd(), host_addr, relay_port) else {
        return Some(Relay::dead_one(client));
    };
    let Ok(host) = dial() else { return Some(Relay::dead_one(client)) };
    // The Mac connects to its own loopback: services bound to 127.0.0.1 work.
    let mut header = [127, 0, 0, 1, 0, 0];
    header[4..].copy_from_slice(&port.to_be_bytes());
    // SAFETY: a 6-byte write to a just-connected stream; the socket buffer is empty.
    if unsafe { libc::write(host.as_raw_fd(), header.as_ptr().cast(), 6) } != 6 {
        return Some(Relay::dead_one(client));
    }
    if sys::set_nonblocking(host.as_raw_fd()).is_err() {
        return Some(Relay::dead_one(client));
    }
    Some(Relay {
        host,
        target: Some(client),
        connected: true,
        header: Vec::new(),
        up: Pipe::new(),
        down: Pipe::new(),
        dead: false,
        udp: false,
        framed: false,
    })
}

/// Pre-redirect destination port of an accepted `host_bound` connection, if
/// it came from one of Kiri's IPv4 (`SOL_IP` / `SO_ORIGINAL_DST`) or IPv6
/// (`SOL_IPV6` / `IP6T_SO_ORIGINAL_DST`) redirect rules.
fn original_dst_port(fd: RawFd, host_addr: [u8; 4], relay_port: u16) -> Option<u16> {
    const SO_ORIGINAL_DST: libc::c_int = 80; // also IP6T_SO_ORIGINAL_DST on SOL_IPV6
    // SAFETY: SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST fill sockaddr_in / sockaddr_in6.
    unsafe {
        let mut dst: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        if libc::getsockopt(fd, libc::SOL_IP, SO_ORIGINAL_DST, (&mut dst as *mut libc::sockaddr_in).cast(), &mut len) == 0 {
            let dst_port = u16::from_be(dst.sin_port);
            return redirected_from(dst.sin_addr.s_addr.to_ne_bytes(), dst_port, host_addr, relay_port).then_some(dst_port);
        }
        let mut dst6: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len6 = std::mem::size_of::<libc::sockaddr_in6>() as u32;
        if libc::getsockopt(fd, libc::SOL_IPV6, SO_ORIGINAL_DST, (&mut dst6 as *mut libc::sockaddr_in6).cast(), &mut len6) == 0 {
            let dst_port = u16::from_be(dst6.sin6_port);
            return redirected_from6(dst6.sin6_addr.s6_addr, dst_port, relay_port).then_some(dst_port);
        }
        None
    }
}

/// Whether a host-bound connection's original destination is one the
/// redirect rules send to the relay: the host's reserved address, or the
/// VM's loopback on another port (published ports only, see
/// `loopback_published_rule`; `relay_port` itself on 127.0.0.1 is
/// indistinguishable from a direct, non-redirected connection).
fn redirected_from(dst: [u8; 4], dst_port: u16, host_addr: [u8; 4], relay_port: u16) -> bool {
    dst == host_addr || (dst == super::netlink::LOOPBACK && dst_port != relay_port)
}

/// The IPv6 counterpart of `redirected_from`: the VM's `::1` loopback on a
/// published port (`loopback_published_rule6`), never `relay_port` itself or
/// any other IPv6 address.
fn redirected_from6(dst: [u8; 16], dst_port: u16, relay_port: u16) -> bool {
    dst == super::netlink::LOOPBACK6 && dst_port != relay_port
}

fn dial_host(port: u32) -> io::Result<OwnedFd> {
    super::transport::dial(port)
}

impl Relay {
    /// A client relayed to the host's vsock `port`, after a first `header`
    /// the host reads before the client's bytes.
    pub fn to_host(client: OwnedFd, port: u32, header: &[u8]) -> Relay {
        let Ok(host) = dial_host(port) else { return Relay::dead_one(client) };
        // SAFETY: a short write to a just-connected stream; its buffer is empty.
        if unsafe { libc::write(host.as_raw_fd(), header.as_ptr().cast(), header.len()) } != header.len() as isize {
            return Relay::dead_one(client);
        }
        if sys::set_nonblocking(host.as_raw_fd()).is_err() {
            return Relay::dead_one(client);
        }
        Relay { host, target: Some(client), connected: true, header: Vec::new(), up: Pipe::new(), down: Pipe::new(), dead: false, udp: false, framed: false }
    }

    /// A relay that only exists to close `fd` on the next sweep.
    pub fn dead_one(fd: OwnedFd) -> Relay {
        Relay { host: fd, target: None, connected: false, header: Vec::new(), up: Pipe::new(), down: Pipe::new(), dead: true, udp: false, framed: false }
    }
}

/// SSH agent forwarding: containers that mount this socket reach the Mac's
/// SSH agent. Each connection is relayed over vsock; keys never leave the Mac.
pub const SSH_AGENT_SOCK: &str = "/run/host-services/ssh-auth.sock";
/// The same socket on a Linux host: under Kiri's own runtime directory, not
/// the host's /run/host-services, which Docker Desktop for Linux also uses
/// for its docker.proxy.sock. Creating that directory root 0700 stopped
/// Docker Desktop from starting (#420), so on a host process the agent
/// never creates or chmods it.
pub const HOST_SSH_AGENT_SOCK: &str = "/run/kiri/host-services/ssh-auth.sock";
pub const SSH_VSOCK_PORT: u32 = 1027;

/// Where the agent listens for SSH agent connections: the VM's
/// /run/host-services, or Kiri's own directory on a Linux host.
fn ssh_agent_sock() -> &'static str {
    ssh_agent_sock_for(super::transport::is_host_process())
}

fn ssh_agent_sock_for(host_process: bool) -> &'static str {
    if host_process { HOST_SSH_AGENT_SOCK } else { SSH_AGENT_SOCK }
}

pub fn listen_ssh_agent() -> io::Result<OwnedFd> {
    listen_ssh_agent_at(ssh_agent_sock())
}

fn listen_ssh_agent_at(sock_path: &str) -> io::Result<OwnedFd> {
    use std::os::unix::fs::DirBuilderExt;
    let (dir, sock_name) = match sock_path.rsplit_once('/') {
        Some((d, name)) if !name.is_empty() => (if d.is_empty() { "/" } else { d }, name),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid socket path: {sock_path}"))),
    };
    if let Some((parent, _)) = dir.rsplit_once('/')
        && !parent.is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // SAFETY: plain unix socket setup against a directory fd opened with O_NOFOLLOW; fds are owned immediately.
    unsafe {
        // The socket below is 0777 for any user in a container. This
        // directory is the agent's own (the VM's /run/host-services, or
        // Kiri's /run/kiri/host-services on a Linux host), so only root,
        // which bind-mounts the socket into containers, may reach it by path.
        // Opened with O_DIRECTORY | O_NOFOLLOW before unlinking or binding so
        // a symlink there is refused without touching its target.
        let dir_c = std::ffi::CString::new(dir).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in directory path"))?;
        let sock_c = std::ffi::CString::new(sock_name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in socket name"))?;
        let dfd = sys::check(
            libc::open(dir_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as _,
            &format!("open {dir}"),
        )?;
        let dfd = OwnedFd::from_raw_fd(dfd as RawFd);
        if libc::geteuid() == 0 {
            sys::check(libc::fchown(dfd.as_raw_fd(), 0, 0) as _, &format!("chown {dir}"))?;
        }
        sys::check(libc::fchmod(dfd.as_raw_fd(), 0o700) as _, &format!("chmod {dir}"))?;
        if libc::unlinkat(dfd.as_raw_fd(), sock_c.as_ptr(), 0) != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOENT) {
                return Err(e);
            }
        }
        let mut a: libc::sockaddr_un = std::mem::zeroed();
        a.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if sock_path.len() >= a.sun_path.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("socket path too long: {sock_path}")));
        }
        let proc_dir = format!("/proc/self/fd/{}", dfd.as_raw_fd());
        let proc_sock = format!("{proc_dir}/{sock_name}");
        let bind_path = if proc_sock.len() < a.sun_path.len() && std::path::Path::new(&proc_dir).exists() {
            proc_sock.as_str()
        } else {
            sock_path
        };
        for (d, s) in a.sun_path.iter_mut().zip(bind_path.bytes()) {
            *d = s as libc::c_char;
        }
        let fd = sys::check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_un).cast(), std::mem::size_of::<libc::sockaddr_un>() as u32) as _, "bind")?;
        // Any user in a container may use it, as with Docker Desktop.
        sys::check(libc::fchmodat(dfd.as_raw_fd(), sock_c.as_ptr(), 0o777, 0) as _, &format!("chmod {sock_path}"))?;
        sys::check(libc::listen(sock.as_raw_fd(), 64) as _, "listen")?;
        Ok(sock)
    }
}

pub fn accept_ssh_agent(listener: &OwnedFd) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: fresh descriptor.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let Ok(host) = dial_host(SSH_VSOCK_PORT) else { return Some(Relay::dead_one(client)) };
    if sys::set_nonblocking(host.as_raw_fd()).is_err() {
        return Some(Relay::dead_one(client));
    }
    Some(Relay { host, target: Some(client), connected: true, header: Vec::new(), up: Pipe::new(), down: Pipe::new(), dead: false, udp: false, framed: false })
}

/// The engine's own API, for containers that mount the docker socket
/// (Testcontainers' Ryuk, CI runners): crates/kiri/src/daemon/binds.rs
/// mounts this socket for `/var/run/docker.sock`, and each connection is
/// relayed over vsock to the daemon on the Mac. In the VM only: on a Linux
/// host containers mount the daemon's socket itself.
pub const ENGINE_SOCK: &str = "/run/host-services/docker.sock";
pub const ENGINE_VSOCK_PORT: u32 = 1036;

pub fn listen_engine() -> io::Result<OwnedFd> {
    listen_unix(ENGINE_SOCK)
}

/// A listening unix socket at `path` (in /run/host-services) for containers
/// that are given it: 0660, root in a container that mounts it.
pub fn listen_unix(path: &str) -> io::Result<OwnedFd> {
    std::fs::create_dir_all("/run/host-services")?;
    let _ = std::fs::remove_file(path);
    // SAFETY: plain unix socket setup; the fd is owned immediately.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) as _, "socket")?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let mut a: libc::sockaddr_un = std::mem::zeroed();
        a.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (d, s) in a.sun_path.iter_mut().zip(path.bytes()) {
            *d = s as libc::c_char;
        }
        sys::check(libc::bind(sock.as_raw_fd(), (&a as *const libc::sockaddr_un).cast(), std::mem::size_of::<libc::sockaddr_un>() as u32) as _, "bind")?;
        // root in a container that was given it, as Docker's root:docker 0660.
        let path = std::ffi::CString::new(path).map_err(|_| io::Error::other("NUL in path"))?;
        libc::chmod(path.as_ptr(), 0o660);
        sys::check(libc::listen(sock.as_raw_fd(), 64) as _, "listen")?;
        Ok(sock)
    }
}

pub fn accept_engine(listener: &OwnedFd) -> Option<Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: fresh descriptor.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let Ok(host) = dial_host(ENGINE_VSOCK_PORT) else { return Some(Relay::dead_one(client)) };
    if sys::set_nonblocking(host.as_raw_fd()).is_err() {
        return Some(Relay::dead_one(client));
    }
    Some(Relay { host, target: Some(client), connected: true, header: Vec::new(), up: Pipe::new(), down: Pipe::new(), dead: false, udp: false, framed: false })
}

static VM_RELAYS_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Forked child serving the VM's `host_bound` (`:1026`) and `egress` (`:1038`)
/// TCP-to-vsock relays independently of `agent::serve_loop` (#1085). Keeping
/// these in a separate process preserves the agent's single-threaded `clone3`
/// invariant while ensuring kernel-originated connections (such as `mount(2)`
/// for an NFS or CIFS volume redirected in `output`) and interactive starts
/// never deadlock against the agent's own poll loop.
pub struct VmRelays {
    #[cfg_attr(not(test), allow(dead_code))]
    pid: libc::pid_t,
    _alive: OwnedFd,
}

impl VmRelays {
    #[cfg(test)]
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }
}

impl Drop for VmRelays {
    fn drop(&mut self) {
        let _ = VM_RELAYS_PID.compare_exchange(
            self.pid,
            0,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// Records when `reap` collects a child: if it was the VM relay worker, marks
/// it gone so `agent::serve_loop` can spawn a replacement.
pub fn exited(pid: libc::pid_t) {
    if pid > 0 {
        let _ = VM_RELAYS_PID.compare_exchange(
            pid,
            -1,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// True once if the VM relay worker exited unexpectedly while `VmRelays` was held.
pub fn take_vm_relays_crash() -> bool {
    VM_RELAYS_PID
        .compare_exchange(-1, 0, std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Relaxed)
        .is_ok()
}

pub fn start_vm_relays(host_addr: [u8; 4], host_port: u16, egress_port: u16) -> io::Result<VmRelays> {
    let host_listener = listen_host_bound(host_port)?;
    let egress_listener = listen_host_bound(egress_port)?;
    let worker = start_vm_relays_with(
        host_listener,
        egress_listener,
        host_addr,
        host_port,
        || dial_host(HOST_VSOCK_PORT),
        || dial_host(EGRESS_VSOCK_PORT),
    )?;
    VM_RELAYS_PID.store(worker.pid, std::sync::atomic::Ordering::Release);
    Ok(worker)
}

pub fn start_vm_relays_with(
    host_listener: OwnedFd,
    egress_listener: OwnedFd,
    host_addr: [u8; 4],
    host_port: u16,
    mut dial_host_bound: impl FnMut() -> io::Result<OwnedFd>,
    mut dial_egress: impl FnMut() -> io::Result<OwnedFd>,
) -> io::Result<VmRelays> {
    let (alive_r, alive_w) = sys::pipe()?;
    let (ready_r, ready_w) = sys::pipe()?;
    let ranges = sys::close_ranges(&[
        host_listener.as_raw_fd(),
        egress_listener.as_raw_fd(),
        alive_r.as_raw_fd(),
        ready_w.as_raw_fd(),
    ]);
    // SAFETY: the agent is single-threaded, so fork creates a consistent copy;
    // the child closes every other descriptor before signalling readiness.
    match unsafe { libc::fork() } {
        0 => {
            drop(alive_w);
            drop(ready_r);
            let ok = close_worker_fds(&ranges);
            let b = [if ok { b'1' } else { b'0' }];
            // SAFETY: writing one byte to the parent over our owned pipe.
            unsafe { libc::write(ready_w.as_raw_fd(), b.as_ptr().cast(), 1) };
            drop(ready_w);
            if !ok {
                // SAFETY: exiting child without running parent destructors.
                unsafe { libc::_exit(1) };
            }
            // Restore default signal mask (the parent blocks SIGCHLD for signalfd)
            // and name the worker process for ps / diagnostics.
            // SAFETY: valid zeroed sigset and static NUL-terminated name in single-threaded child.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
                libc::prctl(libc::PR_SET_NAME, c"kiri-relay".as_ptr());
            }
            vm_relays_loop(&host_listener, &egress_listener, &alive_r, host_addr, host_port, &mut dial_host_bound, &mut dial_egress);
            // SAFETY: exiting child without running parent destructors.
            unsafe { libc::_exit(0) }
        }
        pid if pid < 0 => Err(io::Error::last_os_error()),
        pid => {
            drop((host_listener, egress_listener, alive_r, ready_w));
            let mut b = [0u8; 1];
            let n = loop {
                // SAFETY: reading one byte into a local buffer.
                let n = unsafe { libc::read(ready_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
                if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break n;
            };
            if n != 1 || b[0] != b'1' {
                // SAFETY: killing and reaping our own failed child.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                }
                return Err(io::Error::other("the VM relay worker could not close the agent's descriptors"));
            }
            Ok(VmRelays { pid, _alive: alive_w })
        }
    }
}

fn close_worker_fds(ranges: &[(libc::c_uint, libc::c_uint)]) -> bool {
    for &(first, last) in ranges {
        // SAFETY: closing unused inherited descriptors in the forked worker.
        if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) } == 0 {
            continue;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
            return false;
        }
        let high = std::fs::read_dir("/proc/self/fd")
            .ok()
            .and_then(|list| list.flatten().filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<libc::c_uint>().ok())).max());
        let Some(high) = high else { return false };
        for fd in first..=last.min(high) {
            // SAFETY: closing individual unused descriptors on pre-5.9 kernels.
            unsafe { libc::close(fd as RawFd) };
        }
    }
    true
}

fn vm_relays_loop(
    host_listener: &OwnedFd,
    egress_listener: &OwnedFd,
    alive: &OwnedFd,
    host_addr: [u8; 4],
    host_port: u16,
    dial_host_bound: &mut impl FnMut() -> io::Result<OwnedFd>,
    dial_egress: &mut impl FnMut() -> io::Result<OwnedFd>,
) {
    let mut relays: Vec<Relay> = Vec::new();
    let mut fds: Vec<libc::pollfd> = Vec::with_capacity(16);
    loop {
        fds.clear();
        fds.push(libc::pollfd { fd: alive.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        fds.push(libc::pollfd { fd: host_listener.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        fds.push(libc::pollfd { fd: egress_listener.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        for r in &relays {
            r.interest(&mut fds);
        }
        // SAFETY: `fds` is a valid pollfd slice.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if fds[0].revents != 0 {
            return;
        }
        if fds[1].revents != 0 {
            while let Some(r) = accept_host_bound_with(host_listener, host_addr, host_port, &mut *dial_host_bound) {
                if !r.dead {
                    relays.push(r);
                }
            }
        }
        if fds[2].revents != 0 {
            while let Some(r) = accept_egress_with(egress_listener, host_addr, &mut *dial_egress) {
                if !r.dead {
                    relays.push(r);
                }
            }
        }
        for pfd in &fds[3..] {
            if pfd.revents == 0 {
                continue;
            }
            if let Some(r) = relays.iter_mut().find(|r| r.owns(pfd.fd)) {
                r.step();
            }
        }
        relays.retain(|r| !r.dead);
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    /// The host relay takes connections redirected from the host's address
    /// and from the VM's loopback (`127.0.0.1` and `::1`) on another port
    /// (published ports), never direct connections to the relay's own port or
    /// other addresses.
    #[test]
    fn the_host_relay_takes_the_host_address_and_loopback() {
        let host = [198, 19, 248, 254];
        let relay = 1026;
        assert!(super::redirected_from(host, 8080, host, relay));
        assert!(super::redirected_from(host, relay, host, relay));
        assert!(super::redirected_from([127, 0, 0, 1], 5999, host, relay));
        assert!(!super::redirected_from([127, 0, 0, 1], relay, host, relay), "direct loopback connection to the relay");
        for other in [[192, 168, 64, 2], [172, 17, 0, 1], [127, 0, 0, 2], [0, 0, 0, 0]] {
            assert!(!super::redirected_from(other, 5999, host, relay), "{other:?}");
            assert!(!super::redirected_from(other, relay, host, relay), "{other:?}");
        }
        let lo6 = super::super::netlink::LOOPBACK6;
        assert!(super::redirected_from6(lo6, 5999, relay));
        assert!(!super::redirected_from6(lo6, relay, relay), "direct ::1 connection to the relay");
        for other6 in [
            [0; 16],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1],
            [0xfd, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ] {
            assert!(!super::redirected_from6(other6, 5999, relay), "{other6:?}");
            assert!(!super::redirected_from6(other6, relay, relay), "{other6:?}");
        }
    }

    #[test]
    fn framed_reads_carry_their_length_and_end_with_an_empty_frame() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe writes.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: pipe succeeded, so both are fresh and ours.
        let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // SAFETY: writing a local buffer to a pipe we own.
        assert_eq!(unsafe { libc::write(w.as_raw_fd(), b"abc".as_ptr().cast(), 3) }, 3);
        drop(w);
        let mut buf = Vec::new();
        assert_eq!(super::read_frame_into(r.as_raw_fd(), &mut buf, super::BUF).unwrap(), 3);
        assert_eq!(super::read_frame_into(r.as_raw_fd(), &mut buf, super::BUF).unwrap(), 0);
        assert_eq!(buf, [0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 0, 0]);
        // No room for a frame: not read, and not taken for EOF.
        let full = buf.len() + 4;
        assert_eq!(super::read_frame_into(r.as_raw_fd(), &mut buf, full).unwrap(), 1);
    }

    #[test]
    fn ssh_agent_socket_stays_out_of_the_host_run_host_services() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        // In the VM the socket is the VM's own /run/host-services; on a Linux
        // host it moves under Kiri's /run/kiri, so Docker Desktop for Linux
        // keeps its docker.proxy.sock there (#420).
        assert_eq!(super::ssh_agent_sock_for(false), "/run/host-services/ssh-auth.sock");
        assert_eq!(super::ssh_agent_sock_for(true), "/run/kiri/host-services/ssh-auth.sock");

        let root = std::path::PathBuf::from(format!("/tmp/kiri-ssh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sock = root.join("kiri/host-services/ssh-auth.sock");
        let sock_str = sock.to_str().unwrap();
        let listener = super::listen_ssh_agent_at(sock_str).unwrap();
        assert!(!root.join("host-services").exists(), "sibling host-services must not be created");
        let dir_mode = std::fs::metadata(root.join("kiri/host-services")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "parent directory must be 0700 so unprivileged host users cannot traverse it");
        let meta = std::fs::symlink_metadata(&sock).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o777);
        drop(listener);

        // An existing broader directory is tightened to 0700 and a stale socket is replaced.
        std::fs::set_permissions(root.join("kiri/host-services"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = super::listen_ssh_agent_at(sock_str).unwrap();
        let dir_mode = std::fs::metadata(root.join("kiri/host-services")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        drop(listener);

        // A symlink at the host-services directory is refused without chmodding
        // its target or unlinking an existing file inside it.
        std::fs::remove_dir_all(root.join("kiri/host-services")).unwrap();
        let victim = root.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let canary = victim.join("ssh-auth.sock");
        std::fs::write(&canary, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, root.join("kiri/host-services")).unwrap();
        assert!(super::listen_ssh_agent_at(sock_str).is_err());
        assert_eq!(std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(std::fs::read(&canary).unwrap(), b"keep", "symlink target contents must not be unlinked");

        let long = format!("{}/{}", root.display(), "a".repeat(120));
        assert_eq!(super::listen_ssh_agent_at(&long).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn egress_dst_guard_rejects_local_and_allows_vpn_and_public_destinations() {
        let host = super::super::net::HOST_ADDR;
        assert!(!super::egress_dst_allowed([127, 0, 0, 1], 443, host));
        assert!(!super::egress_dst_allowed([0, 0, 0, 0], 443, host));
        assert!(!super::egress_dst_allowed([169, 254, 169, 254], 80, host));
        assert!(!super::egress_dst_allowed([224, 0, 0, 1], 80, host));
        assert!(!super::egress_dst_allowed([255, 255, 255, 255], 80, host));
        assert!(!super::egress_dst_allowed(host, 80, host));
        assert!(!super::egress_dst_allowed([10, 0, 5, 10], 0, host));
        assert!(super::egress_dst_allowed([10, 0, 5, 10], 443, host));
        assert!(super::egress_dst_allowed([10, 254, 99, 10], 8443, host));
        assert!(super::egress_dst_allowed([198, 18, 2, 3], 443, host));
    }

    #[test]
    fn egress_redirect_relays_vpn_tcp_with_original_dst_and_exempts_bridge_peers() {
        use std::io::{Read, Write};
        use super::super::{net, netlink, sys};

        // Requires root (CAP_NET_ADMIN / CLONE_NEWNET) on Linux.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }

        let spawn_netns_holder = || -> (libc::pid_t, std::fs::File) {
            let mut pipe = [0; 2];
            assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                unsafe {
                    libc::close(pipe[0]);
                    if libc::unshare(libc::CLONE_NEWNET) != 0 {
                        libc::_exit(1);
                    }
                    let _ = libc::write(pipe[1], b"1".as_ptr().cast(), 1);
                    libc::close(pipe[1]);
                    loop {
                        libc::pause();
                    }
                }
            }
            unsafe { libc::close(pipe[1]) };
            let mut b = [0u8; 1];
            assert_eq!(unsafe { libc::read(pipe[0], b.as_mut_ptr().cast(), 1) }, 1);
            unsafe { libc::close(pipe[0]) };
            let ns = std::fs::File::open(format!("/proc/{pid}/ns/net")).expect("open child netns");
            (pid, ns)
        };

        // Run inside a forked child with its own root network namespace so the
        // host machine's interfaces and nftables rules are never touched.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            sys::close_now(&sys::close_ranges(&[]));
            unsafe {
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(2);
                }
            }
            let mut nl = netlink::Netlink::open(libc::NETLINK_ROUTE).unwrap();
            netlink::set_up(&mut nl, 1).unwrap();
            netlink::create_bridge(&mut nl, "eth0").unwrap();
            let eth0 = netlink::index_of("eth0").unwrap();
            netlink::add_address(&mut nl, eth0, [192, 168, 64, 2], 24).unwrap();
            netlink::set_up(&mut nl, eth0).unwrap();
            netlink::add_default_route(&mut nl, eth0, [192, 168, 64, 1]).unwrap();
            sys::write_file("/proc/sys/net/ipv4/ip_forward", "1").unwrap();

            let (c1_pid, c1_ns) = spawn_netns_holder();
            let (c2_pid, c2_ns) = spawn_netns_holder();

            let mut bridges = net::Bridges::default();
            net::attach_container(
                &mut bridges,
                "kiri0",
                "kv_eg1",
                c1_pid,
                None,
                [172, 18, 0, 2],
                16,
                [172, 18, 0, 1],
                None,
                None,
                net::Plug::default(),
            )
            .unwrap();
            net::attach_container(
                &mut bridges,
                "kiri0",
                "kv_eg2",
                c2_pid,
                None,
                [172, 18, 0, 3],
                16,
                [172, 18, 0, 1],
                None,
                None,
                net::Plug::default(),
            )
            .unwrap();

            let skip = [([127, 0, 0, 0], 8), ([172, 18, 0, 0], 16), ([192, 168, 64, 0], 24)];
            netlink::install_nat_with_egress(
                eth0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                true,
                &[],
                [192, 168, 64, 1],
                &["kiri0".to_owned()],
                None,
                net::EGRESS_RELAY_PORT,
                &[([10, 254, 99, 0], 24)],
                &skip,
            )
            .unwrap();

            let listener = super::listen_host_bound(net::EGRESS_RELAY_PORT).unwrap();

            // 1) Container 1 dials mock VPN destination 10.254.99.10:8443.
            let c1_sock = netlink::in_netns(&c1_ns, || super::connect([10, 254, 99, 10], 8443)).unwrap();
            let mut pfd = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut pfd, 1, 2000) }, 1, "egress listener must receive redirected SYN");

            let mut pair = [0; 2];
            assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) }, 0);
            let mut mock_host = unsafe { std::fs::File::from_raw_fd(pair[0]) };
            let relay_host = unsafe { OwnedFd::from_raw_fd(pair[1]) };

            let mut relay = super::accept_egress_with(&listener, net::HOST_ADDR, || Ok(relay_host)).expect("accept_egress");
            assert!(!relay.dead, "redirected VPN connection must be accepted");

            let mut hdr = [0u8; 6];
            mock_host.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr, [10, 254, 99, 10, 0x20, 0xfb], "SO_ORIGINAL_DST must report 10.254.99.10:8443");

            let mut c1_pfd = libc::pollfd { fd: c1_sock.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut c1_pfd, 1, 2000) }, 1);
            let req = b"GET /vpn HTTP/1.1\r\n\r\n";
            assert_eq!(unsafe { libc::write(c1_sock.as_raw_fd(), req.as_ptr().cast(), req.len()) }, req.len() as isize);

            relay.step();
            let mut got_req = vec![0u8; req.len()];
            mock_host.read_exact(&mut got_req).unwrap();
            assert_eq!(got_req, req);

            let resp = b"HTTP/1.1 200 OK\r\n\r\nvpn-ok";
            mock_host.write_all(resp).unwrap();
            drop(mock_host);

            for _ in 0..20 {
                relay.step();
                if relay.dead {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            unsafe {
                let flags = libc::fcntl(c1_sock.as_raw_fd(), libc::F_GETFL);
                libc::fcntl(c1_sock.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
            let mut c1_file = unsafe { std::fs::File::from_raw_fd(c1_sock.as_raw_fd()) };
            std::mem::forget(c1_sock);
            let mut got_resp = vec![0u8; resp.len()];
            c1_file.read_exact(&mut got_resp).unwrap();
            assert_eq!(got_resp, resp);
            let mut eof = [0u8; 1];
            assert_eq!(c1_file.read(&mut eof).unwrap(), 0, "relay must pass clean EOF to container");

            // 2) Even under full host egress (0.0.0.0/0), container-to-container
            // TCP on the bridge (172.18.0.2 -> 172.18.0.3:9090) is exempt and
            // connects directly without hitting the egress relay listener.
            netlink::install_nat_with_egress(
                eth0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                true,
                &[],
                [192, 168, 64, 1],
                &["kiri0".to_owned()],
                None,
                net::EGRESS_RELAY_PORT,
                &[([0, 0, 0, 0], 0)],
                &skip,
            )
            .unwrap();

            let peer_listener = netlink::in_netns(&c2_ns, || std::net::TcpListener::bind("172.18.0.3:9090")).unwrap();
            let mut peer_client = netlink::in_netns(&c1_ns, || std::net::TcpStream::connect("172.18.0.3:9090")).unwrap();
            let mut check_egress = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut check_egress, 1, 50) }, 0, "bridge peer traffic must not hit egress listener");
            let (mut peer_accepted, _) = peer_listener.accept().unwrap();
            peer_client.write_all(b"peer-ping").unwrap();
            let mut peer_buf = [0u8; 9];
            peer_accepted.read_exact(&mut peer_buf).unwrap();
            assert_eq!(&peer_buf, b"peer-ping");

            unsafe {
                libc::kill(c1_pid, libc::SIGKILL);
                libc::kill(c2_pid, libc::SIGKILL);
                libc::_exit(0);
            }
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed with status {status}");
    }

    /// A datagram frame whose length can never fit the relay's buffer ends
    /// the session with an error; before, the relay waited for it for good.
    #[test]
    fn a_datagram_frame_too_long_for_the_buffer_ends_the_relay() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors socketpair writes.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0, fds.as_mut_ptr()) }, 0);
        // SAFETY: socketpair succeeded, so both are fresh and ours.
        let (host, peer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let mut frame = vec![0xffu8, 0xff];
        frame.resize(super::BUF + 8, 0);
        // SAFETY: writing a local buffer to a socket we own.
        let n = unsafe { libc::write(peer.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        assert!(n > super::BUF as isize / 2, "{n}");
        let mut t = [0; 2];
        // SAFETY: as above, a datagram pair for the relay's target side.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, t.as_mut_ptr()) }, 0);
        // SAFETY: socketpair succeeded, so both are fresh and ours.
        let (target, _far) = unsafe { (OwnedFd::from_raw_fd(t[0]), OwnedFd::from_raw_fd(t[1])) };
        let (mut up, mut down) = (super::Pipe::new(), super::Pipe::new());
        let mut ended = false;
        for _ in 0..8 {
            if super::udp_step(host.as_raw_fd(), target.as_raw_fd(), &mut up, &mut down).is_err() {
                ended = true;
                break;
            }
        }
        assert!(ended && up.shut && down.shut, "the relay waits for a frame that cannot fit");
    }

    /// Outbound TCP sockets originated by the VM itself (such as the kernel's
    /// NFSv4 client during `mount(2)`, redirected in `output` to `:1038` or
    /// `:1026`) complete their handshake and RPC exchange through the forked
    /// `VmRelays` worker even while the parent agent thread is blocked (#1085).
    #[test]
    fn forked_vm_relays_pump_output_redirected_rpc_while_parent_blocks() {
        use crate::linux::{net, netlink, sys};
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};

        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let sock_dir = std::env::temp_dir().join(format!("kiri-vm-relays-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sock_dir);
        std::fs::create_dir_all(&sock_dir).unwrap();
        let egress_sock = sock_dir.join("h1038.sock");
        let host_sock = sock_dir.join("h1026.sock");

        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            sys::close_now(&sys::close_ranges(&[]));
            unsafe {
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(2);
                }
            }
            let mut nl = netlink::Netlink::open(libc::NETLINK_ROUTE).unwrap();
            netlink::set_up(&mut nl, 1).unwrap();
            netlink::create_bridge(&mut nl, "eth0").unwrap();
            let eth0 = netlink::index_of("eth0").unwrap();
            netlink::add_address(&mut nl, eth0, [192, 168, 64, 2], 24).unwrap();
            netlink::set_up(&mut nl, eth0).unwrap();
            netlink::add_default_route(&mut nl, eth0, [192, 168, 64, 1]).unwrap();
            sys::write_file("/proc/sys/net/ipv4/ip_forward", "1").unwrap();

            let skip = [([127, 0, 0, 0], 8), ([192, 168, 64, 0], 24)];
            netlink::install_nat_with_egress(
                eth0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                true,
                &[],
                [192, 168, 64, 1],
                &[],
                None,
                net::EGRESS_RELAY_PORT,
                &[([10, 0, 0, 0], 12)],
                &skip,
            )
            .unwrap();

            let mock_egress = UnixListener::bind(&egress_sock).unwrap();
            let mock_host = UnixListener::bind(&host_sock).unwrap();
            // Separate mock Mac host process answering the 6-byte header + 44-byte RPC NULL.
            let host_srv = unsafe { libc::fork() };
            assert!(host_srv >= 0);
            if host_srv == 0 {
                let (mut stream, _) = mock_egress.accept().unwrap();
                let mut hdr = [0u8; 6];
                stream.read_exact(&mut hdr).unwrap();
                assert_eq!(hdr, [10, 0, 2, 10, 0x08, 0x01], "expected 10.0.2.10:2049");
                let mut rpc_call = [0u8; 44];
                stream.read_exact(&mut rpc_call).unwrap();
                assert_eq!(&rpc_call[..4], b"\x80\x00\x00\x28");
                stream.write_all(&[0x80, 0x00, 0x00, 0x14, 0x28, 0xb0, 0xf2, 0x05, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
                drop(stream);

                let (mut hstream, _) = mock_host.accept().unwrap();
                let mut hhdr = [0u8; 6];
                hstream.read_exact(&mut hhdr).unwrap();
                assert_eq!(hhdr, [127, 0, 0, 1, 0x08, 0x01], "expected host.docker.internal:2049 -> 127.0.0.1:2049");
                let mut ping = [0u8; 4];
                hstream.read_exact(&mut ping).unwrap();
                assert_eq!(&ping, b"nfs4");
                hstream.write_all(b"ok24").unwrap();
                drop(hstream);
                unsafe { libc::_exit(0) };
            }
            drop((mock_egress, mock_host));

            // Extra descriptor in the parent agent that the relay worker must NOT keep open.
            let (leak_r, leak_w) = sys::pipe().unwrap();

            let host_l = super::listen_host_bound(net::HOST_RELAY_PORT).unwrap();
            let egress_l = super::listen_host_bound(net::EGRESS_RELAY_PORT).unwrap();
            let host_path = host_sock.clone();
            let egress_path = egress_sock.clone();
            let worker = super::start_vm_relays_with(
                host_l,
                egress_l,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                move || UnixStream::connect(&host_path).map(OwnedFd::from),
                move || UnixStream::connect(&egress_path).map(OwnedFd::from),
            )
            .unwrap();
            let worker_pid = worker.pid();

            // Verify worker closed `leak_w`: dropping parent's `leak_w` yields immediate EOF on `leak_r`.
            drop(leak_w);
            let mut probe = [0u8; 1];
            assert_eq!(unsafe { libc::read(leak_r.as_raw_fd(), probe.as_mut_ptr().cast(), 1) }, 0, "worker must not hold parent descriptors");

            // Parent blocks synchronously (never calling `relay.step()`), simulating `libc::mount` for NFSv4!
            let mut nfs = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([10, 0, 2, 10], 2049)),
                std::time::Duration::from_secs(2),
            )
            .unwrap();
            nfs.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut call = [0u8; 44];
            call[..8].copy_from_slice(&[0x80, 0x00, 0x00, 0x28, 0x28, 0xb0, 0xf2, 0x05]);
            nfs.write_all(&call).unwrap();
            let mut reply = [0u8; 24];
            nfs.read_exact(&mut reply).unwrap();
            assert_eq!(&reply[..8], &[0x80, 0x00, 0x00, 0x14, 0x28, 0xb0, 0xf2, 0x05]);
            drop(nfs);

            // Also verify `host.docker.internal:2049` (`output` -> `:1026`) works while parent blocks.
            let mut host_nfs = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from((net::HOST_ADDR, 2049)),
                std::time::Duration::from_secs(2),
            )
            .unwrap();
            host_nfs.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            host_nfs.write_all(b"nfs4").unwrap();
            let mut hreply = [0u8; 4];
            host_nfs.read_exact(&mut hreply).unwrap();
            assert_eq!(&hreply, b"ok24");
            drop(host_nfs);

            drop(worker);
            let mut wstatus: libc::c_int = 0;
            assert_eq!(unsafe { libc::waitpid(worker_pid, &mut wstatus, 0) }, worker_pid);
            assert!(libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0);
            let mut hstatus: libc::c_int = 0;
            assert_eq!(unsafe { libc::waitpid(host_srv, &mut hstatus, 0) }, host_srv);
            assert!(libc::WIFEXITED(hstatus) && libc::WEXITSTATUS(hstatus) == 0);
            unsafe { libc::_exit(0) };
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        let _ = std::fs::remove_dir_all(&sock_dir);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed with status {status}");
    }
}

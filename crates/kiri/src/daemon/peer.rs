//! Who is calling the containerd socket, and whose filesystem their paths
//! name (DESIGN.md section 6).
//!
//! Every connection is tagged when it is accepted: its credentials from the
//! kernel (`getpeereid` on macOS, `SO_PEERCRED` on Linux) and where the
//! client lives. Handlers that read a path from a request (FIFOs, log URIs,
//! bind sources; later phases) resolve it in that peer's filesystem, never
//! in a fixed one. Phase 1 serves no path-bearing RPC; the tag is carried
//! on every request already, so those handlers find it in place.
//!
//! The access rule is checked on accept, before a byte of HTTP/2 is read,
//! as defence in depth behind the socket's own permissions:
//!
//! - macOS: the peer's uid must be the daemon's (the socket is 0600 in a
//!   0700 directory already);
//! - Linux: root, the daemon's own uid, or a member of the socket's group
//!   (`KIRI_SOCKET_GROUP`, `kiri` as packaged), the docker.sock rule. That
//!   access is root-equivalent on a Linux host, as docker's is.

use std::io;

/// Where a client lives, which decides how its paths are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A host whose kernel is not the engine's: macOS, or Windows through
    /// kiri-win's pipe relay. Paths go through the Docker API's rules for
    /// that host (`binds.rs`, `guest_bind_source`).
    HostOtherKernel,
    /// A Linux host that runs containers on its own kernel: plain host
    /// paths, opened with the peer's credentials.
    HostSameKernel,
    /// A container that reached the socket from inside the engine (the
    /// VM's relay, or on a Linux host the socket itself): paths resolve
    /// inside that container's root, by the guest agent.
    Engine { container: String, pid: u32 },
}

/// A connected client, as the kernel describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    /// Its process, where the kernel says (macOS, Linux).
    pub pid: Option<i32>,
    pub kind: Kind,
}

/// The kind of peer a client on this host's socket is.
pub fn host_kind() -> Kind {
    if cfg!(target_os = "macos") {
        return Kind::HostOtherKernel;
    }
    // In WSL the clients that matter are Windows programs relayed by
    // kiri-win; one that dials the socket from inside the distro is
    // treated the same until the relay tags its connections (DESIGN.md 6).
    #[cfg(target_os = "linux")]
    if super::binds::wsl().is_some() {
        return Kind::HostOtherKernel;
    }
    Kind::HostSameKernel
}

/// The peer at the other end of a connected unix socket.
pub fn of(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<Peer> {
    let (uid, gid, pid) = creds(fd)?;
    Ok(Peer { uid, gid, pid, kind: host_kind() })
}

#[cfg(target_os = "linux")]
fn creds(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<(u32, u32, Option<i32>)> {
    use std::os::fd::AsRawFd;
    let mut c = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `c`, a ucred.
    let r = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut c as *mut libc::ucred).cast(), &mut len) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((c.uid, c.gid, (c.pid > 0).then_some(c.pid)))
}

#[cfg(target_os = "macos")]
fn creds(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<(u32, u32, Option<i32>)> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: getpeereid writes the two ids.
    if unsafe { libc::getpeereid(fd.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: LOCAL_PEERPID writes a pid_t into `pid`.
    let r = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&mut pid as *mut libc::pid_t).cast(), &mut len) };
    Ok((uid, gid, (r == 0 && pid > 0).then_some(pid)))
}

/// Who may use the socket: the daemon's own uid, and on Linux root and the
/// socket group's members.
#[derive(Debug, Clone)]
pub struct Rule {
    me: u32,
    /// Linux: the socket group's id and its members' names.
    group: Option<(u32, Vec<String>)>,
}

impl Rule {
    /// The rule for this daemon: its effective uid and, on Linux, the group
    /// `KIRI_SOCKET_GROUP` names.
    pub fn for_daemon() -> Rule {
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        Rule { me, group: socket_group() }
    }

    /// Whether `peer` may use the socket; why not, if not.
    pub fn admit(&self, peer: &Peer) -> Result<(), String> {
        if peer.uid == self.me {
            return Ok(());
        }
        if cfg!(target_os = "linux") {
            if peer.uid == 0 {
                return Ok(());
            }
            if let Some((gid, members)) = &self.group
                && (peer.gid == *gid || user_name(peer.uid).is_some_and(|n| members.contains(&n)) || in_group(peer.uid, peer.gid, *gid))
            {
                return Ok(());
            }
        }
        Err(format!("uid {} may not use this socket", peer.uid))
    }

    #[cfg(test)]
    fn new(me: u32, group: Option<(u32, Vec<String>)>) -> Rule {
        Rule { me, group }
    }
}

#[cfg(target_os = "linux")]
fn socket_group() -> Option<(u32, Vec<String>)> {
    if crate::node::node_mode() {
        return None;
    }
    let name = std::env::var("KIRI_SOCKET_GROUP").ok().filter(|g| !g.is_empty())?;
    let c = std::ffi::CString::new(name.clone()).ok()?;
    // SAFETY: getgrnam with a valid C string; the gid is read at once.
    let gid = unsafe {
        let g = libc::getgrnam(c.as_ptr());
        if g.is_null() {
            return None;
        }
        (*g).gr_gid
    };
    Some((gid, super::access::members(&name).unwrap_or_default()))
}

#[cfg(not(target_os = "linux"))]
fn socket_group() -> Option<(u32, Vec<String>)> {
    None
}

/// A user's name, if the account exists.
fn user_name(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 4096];
    // SAFETY: a zeroed passwd for getpwuid_r to fill, its strings in `buf`.
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) != 0 || out.is_null() || pw.pw_name.is_null() {
            return None;
        }
        Some(std::ffi::CStr::from_ptr(pw.pw_name).to_string_lossy().into_owned())
    }
}

/// Whether the account `uid` (primary group `gid`) has `group` among its
/// groups, as the system's group database says.
#[cfg(target_os = "linux")]
fn in_group(uid: u32, gid: u32, group: u32) -> bool {
    let Some(name) = user_name(uid).and_then(|n| std::ffi::CString::new(n).ok()) else { return false };
    let mut groups = vec![0 as libc::gid_t; 256];
    let mut n = groups.len() as libc::c_int;
    // SAFETY: getgrouplist writes at most `n` ids and sets `n` to the count.
    let r = unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut n) };
    r >= 0 && groups[..n.max(0) as usize].contains(&group)
}

#[cfg(not(target_os = "linux"))]
fn in_group(_uid: u32, _gid: u32, _group: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(uid: u32, gid: u32) -> Peer {
        Peer { uid, gid, pid: Some(1), kind: host_kind() }
    }

    #[test]
    fn the_daemons_own_user_gets_in() {
        let r = Rule::new(501, None);
        assert!(r.admit(&peer(501, 20)).is_ok());
        assert!(r.admit(&peer(502, 20)).is_err());
    }

    #[test]
    fn root_and_the_group_only_on_linux() {
        let r = Rule::new(0, Some((990, vec!["alice".into()])));
        assert!(r.admit(&peer(0, 0)).is_ok());
        let member_by_gid = r.admit(&peer(1000, 990)).is_ok();
        let stranger = r.admit(&peer(1001, 1001)).is_ok();
        assert_eq!(member_by_gid, cfg!(target_os = "linux"));
        assert!(!stranger);
        // macOS: root is not the user who runs Kiri.
        let mac = Rule::new(501, None);
        assert_eq!(mac.admit(&peer(0, 0)).is_ok(), cfg!(target_os = "linux"));
    }

    #[test]
    fn credentials_of_a_socket_pair_are_ours() {
        use std::os::fd::AsFd;
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let p = of(a.as_fd()).unwrap();
        // SAFETY: plain id getters.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!((p.uid, p.gid), (uid, gid));
        assert_eq!(p.pid, Some(std::process::id() as i32));
        assert!(Rule::for_daemon().admit(&p).is_ok());
    }
}

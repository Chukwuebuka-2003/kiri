//! Task IO for containerd clients that live in a container (DESIGN.md 5, 6):
//! the client named a FIFO or a log file in *its* filesystem, so it is
//! opened here, inside that container's root, never in the VM's or the
//! host's. One forked child per stream (the copy service's `PEER_OPEN`),
//! which relays between the file and its vsock connection to the daemon.
//!
//! The lookup is confined: `/proc/<client pid>/root` is the root, and
//! `openat2` with `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS` keeps every
//! symlink and `..` inside it; the last component is never a symlink
//! (`O_NOFOLLOW`). The open is made with the client's file-system ids, so
//! it reaches only what the client itself could open. The client must be
//! a process of the container it claims (its cgroup says so).

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use kiri_proto::{peer_open, CopySpec, Msg};

/// Opens what `spec` names and relays it over `conn` until either side ends.
pub fn serve(conn: &mut fs::File, spec: &CopySpec<'_>, running: &[(&str, libc::pid_t)]) -> io::Result<()> {
    let file = match open(spec, running) {
        Ok(f) => f,
        Err(e) => return reply(conn, Msg::Error(&format!("{}: {e}", spec.path))),
    };
    reply(conn, Msg::CopyDone)?;
    if spec.flags & peer_open::READ != 0 { from_file(conn, file) } else { to_file(conn, file) }
}

fn reply(conn: &mut fs::File, m: Msg<'_>) -> io::Result<()> {
    let mut out = Vec::new();
    m.encode(&mut out);
    conn.write_all(&out)
}

/// The client's container and pid, checked; its file-system ids taken on.
fn open(spec: &CopySpec<'_>, running: &[(&str, libc::pid_t)]) -> io::Result<fs::File> {
    let pid: libc::pid_t = spec.layers.iter().next().and_then(|p| p.parse().ok()).filter(|p| *p > 0).ok_or_else(|| io::Error::other("no client pid"))?;
    let Some(&(_, init_pid)) = running.iter().find(|(id, _)| *id == spec.id) else {
        return Err(io::Error::other(format!("container {} is not running", spec.id)));
    };
    let init_cg = fs::read_to_string(format!("/proc/{init_pid}/cgroup"))
        .ok()
        .and_then(|c| c.lines().find_map(|l| l.strip_prefix("0::")).map(|p| p.trim_end().to_owned()));
    let in_container = || {
        fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|c| {
            belongs(&c, spec.id)
                || init_cg.as_deref().is_some_and(|icg| {
                    c.lines()
                        .find_map(|l| l.strip_prefix("0::"))
                        .map(str::trim_end)
                        .is_some_and(|pcg| pcg == icg || pcg.strip_prefix(icg).is_some_and(|r| r.starts_with('/')))
                })
        })
    };
    if !in_container() {
        return Err(io::Error::other("the client is not in its container"));
    }
    let root = fs::File::open(format!("/proc/{pid}/root"))?;
    let (uid, gid) = fs_ids(pid)?;
    // Again, now the root is held: the pid was not reused in between.
    if !in_container() {
        return Err(io::Error::other("the client has gone"));
    }
    let flags = spec.flags;
    let mode = if flags & peer_open::LOG != 0 {
        libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT
    } else if flags & peer_open::READ != 0 {
        // Never blocks; poll reports the end only once a writer has come
        // and gone (Linux), so a client that opens late is still heard.
        libc::O_RDONLY | libc::O_NONBLOCK
    } else {
        // Read-write never blocks waiting for a reader, and keeps what is
        // written until the client reads it.
        libc::O_RDWR | libc::O_NONBLOCK
    };
    // SAFETY: setfsuid/setfsgid change only this process's file-system ids;
    // this child exists for this one open and relay.
    unsafe {
        libc::setfsgid(gid);
        libc::setfsuid(uid);
    }
    open_checked(&root, spec.path, mode, flags & peer_open::LOG != 0)
}

/// Opens `path` in `root` with `mode` if it is a regular file (`log`) or a
/// FIFO, checking the type before it is opened for real.
fn open_checked(root: &fs::File, path: &str, mode: i32, log: bool) -> io::Result<fs::File> {
    let kind_ok = |f: &fs::File| -> io::Result<()> {
        let t = f.metadata()?.file_type();
        if if log { t.is_file() } else { t.is_fifo() } {
            Ok(())
        } else {
            Err(io::Error::other(if log { "not a regular file" } else { "not a FIFO" }))
        }
    };
    // The type is checked on an O_PATH descriptor before anything is
    // opened for real, so a device node the client made is never opened
    // (review 1 L5). A log that does not exist yet is made new (O_EXCL).
    let f = match open_in(root, path, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) {
        Ok(at) => {
            kind_ok(&at)?;
            reopen(&at, (mode & !libc::O_CREAT) | libc::O_CLOEXEC | libc::O_NOCTTY)?
        }
        Err(e) if log && e.raw_os_error() == Some(libc::ENOENT) => open_in(root, path, mode | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY)?,
        Err(e) => return Err(e),
    };
    kind_ok(&f)?;
    Ok(f)
}

/// Opens what an O_PATH descriptor names, through /proc/self/fd.
fn reopen(at: &fs::File, flags: i32) -> io::Result<fs::File> {
    let p = std::ffi::CString::new(format!("/proc/self/fd/{}", at.as_raw_fd())).map_err(io::Error::other)?;
    // SAFETY: a NUL-terminated path; the result is checked.
    let fd = unsafe { libc::open(p.as_ptr(), flags, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

/// The cgroup Kiri's containers go under, as `/proc/<pid>/cgroup` shows
/// it to the agent: `/kiri` in the VM; on a Linux host where the agent's
/// cgroup puts it, such as `/system.slice/kiri.service/kiri`.
static CONTAINERS_CGROUP: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_containers_cgroup(dir: &std::path::Path) {
    let rel = dir.strip_prefix("/sys/fs/cgroup").map_or_else(|_| "/kiri".to_owned(), |r| format!("/{}", r.display()));
    let _ = CONTAINERS_CGROUP.set(rel);
}

fn containers_cgroup() -> &'static str {
    CONTAINERS_CGROUP.get().map_or("/kiri", String::as_str)
}

/// The Kiri container a `/proc/<pid>/cgroup` puts it in: only directly
/// under Kiri's own cgroup `prefix` (or below its container's cgroup, which
/// a container may make). A `kiri/<id>` anywhere else (a user's delegated
/// subtree) is not one.
pub fn container_of<'a>(cgroup: &'a str, prefix: &str) -> Option<&'a str> {
    cgroup.lines().filter_map(|l| l.strip_prefix("0::")).find_map(|p| {
        let rest = p.trim_end().strip_prefix(prefix.trim_end_matches('/'))?.strip_prefix('/')?;
        let id = rest.split('/').next()?;
        (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
    })
}

/// Whether a `/proc/<pid>/cgroup` puts it in Kiri's container `id` (or a
/// cgroup below it, which a container may make).
pub fn belongs(cgroup: &str, id: &str) -> bool {
    container_of(cgroup, containers_cgroup()) == Some(id)
}

/// The pid's file-system uid and gid (the fourth field of Uid:/Gid:).
fn fs_ids(pid: libc::pid_t) -> io::Result<(u32, u32)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let field = |key: &str| status.lines().find_map(|l| l.strip_prefix(key)).and_then(|v| v.split_whitespace().nth(3)).and_then(|v| v.parse().ok());
    Ok((field("Uid:").ok_or_else(|| io::Error::other("no uid"))?, field("Gid:").ok_or_else(|| io::Error::other("no gid"))?))
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;

/// `path` opened inside `root`: openat2 confined to it, or, on a kernel
/// without openat2, Kiri's own in-root lookup and a reopen.
fn open_in(root: &fs::File, path: &str, flags: i32) -> io::Result<fs::File> {
    if path.contains('\0') || !path.starts_with('/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "an absolute path is needed"));
    }
    let c = std::ffi::CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: a zeroed open_how filled field by field.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = flags as u64;
    how.mode = if flags & libc::O_CREAT != 0 { 0o640 } else { 0 };
    how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;
    // SAFETY: openat2 with a valid dirfd, path and open_how of the size passed.
    let fd = unsafe { libc::syscall(libc::SYS_openat2, root.as_raw_fd(), c.as_ptr(), &how as *const libc::open_how, std::mem::size_of::<libc::open_how>()) };
    if fd >= 0 {
        // SAFETY: a fresh descriptor.
        return Ok(unsafe { fs::File::from_raw_fd(fd as RawFd) });
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() != Some(libc::ENOSYS) {
        return Err(e);
    }
    let last = if flags & libc::O_CREAT != 0 { super::inroot::Last::File } else { super::inroot::Last::Exists };
    let found = super::inroot::open(std::os::fd::AsFd::as_fd(root), Path::new(path), last)?;
    // The in-root lookup never leaves a symlink as the last component.
    let p = found.proc_path();
    // SAFETY: reopening an O_PATH descriptor we hold through /proc.
    let fd = unsafe { libc::open(p.as_ptr(), (flags & !libc::O_CREAT & !libc::O_NOFOLLOW) | libc::O_CLOEXEC, 0o640) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn poll2(a: RawFd, ea: i16, b: RawFd, eb: i16) -> (i16, i16) {
    let mut p = [libc::pollfd { fd: a, events: ea, revents: 0 }, libc::pollfd { fd: b, events: eb, revents: 0 }];
    // SAFETY: two pollfds that live through the call.
    let n = unsafe { libc::poll(p.as_mut_ptr(), 2, -1) };
    if n < 0 {
        return (0, 0);
    }
    (p[0].revents, p[1].revents)
}

/// The daemon's bytes into the file, until the daemon ends the stream.
fn to_file(conn: &mut fs::File, file: fs::File) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match conn.read(&mut buf) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => n,
        };
        let mut off = 0;
        while off < n {
            // SAFETY: writing part of a local buffer.
            let w = unsafe { libc::write(file.as_raw_fd(), buf[off..n].as_ptr().cast(), n - off) };
            if w > 0 {
                off += w as usize;
                continue;
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock => {
                    // Wait for room, or for the daemon to give up on us.
                    let (_, c) = poll2(file.as_raw_fd(), libc::POLLOUT, conn.as_raw_fd(), libc::POLLRDHUP);
                    if c & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR) != 0 {
                        return Ok(());
                    }
                }
                io::ErrorKind::Interrupted => {}
                _ => return Ok(()),
            }
        }
    }
}

/// The file's bytes to the daemon, until the client closes its end; then a
/// half-close says so.
fn from_file(conn: &mut fs::File, file: fs::File) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (f, c) = poll2(file.as_raw_fd(), libc::POLLIN, conn.as_raw_fd(), libc::POLLRDHUP);
        if c & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR) != 0 {
            return Ok(());
        }
        if f == 0 {
            continue;
        }
        // SAFETY: reading into a local buffer.
        let n = unsafe { libc::read(file.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            if conn.write_all(&buf[..n as usize]).is_err() {
                return Ok(());
            }
            continue;
        }
        if n < 0 && matches!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
            continue;
        }
        break;
    }
    // SAFETY: half-closing the socket we own.
    unsafe { libc::shutdown(conn.as_raw_fd(), libc::SHUT_WR) };
    // Until the daemon closes: then nothing of ours is left open.
    let _ = conn.read(&mut buf);
    Ok(())
}

/// The containerd socket inside the engine, for containers that mount it
/// (`/run/containerd/containerd.sock` → this). Each connection is relayed
/// to the daemon over vsock with a first line naming who is calling: the
/// container (from the client's cgroup), its pid, uid and gid, which the
/// client cannot forge. VM only: on a Linux host containers mount the
/// daemon's socket itself and the daemon reads the same from /proc.
pub const CONTAINERD_SOCK: &str = "/run/host-services/containerd.sock";
pub const CONTAINERD_VSOCK_PORT: u32 = 1037;

/// The tag line for a client at `fd`, or None when it is not a process of
/// a Kiri container.
pub fn tag(fd: RawFd) -> Option<String> {
    let mut c = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into a ucred.
    let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut c as *mut libc::ucred).cast(), &mut len) };
    if r != 0 || c.pid <= 0 {
        return None;
    }
    let cg = fs::read_to_string(format!("/proc/{}/cgroup", c.pid)).ok()?;
    let id = container_of(&cg, containers_cgroup())?;
    Some(format!("{id} {} {} {}\n", c.pid, c.uid, c.gid))
}

/// Accepts one client of the in-engine containerd socket: a relay to the
/// daemon whose first bytes are the client's tag; a client that is not in
/// a container is closed.
pub fn accept(listener: &OwnedFd) -> Option<super::relay::Relay> {
    // SAFETY: accept4 on a listening socket we own; the fd is owned immediately.
    let fd = unsafe { libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: fresh descriptor.
    let client = unsafe { OwnedFd::from_raw_fd(fd) };
    let Some(tag) = tag(client.as_raw_fd()) else {
        return Some(super::relay::Relay::dead_one(client));
    };
    Some(super::relay::Relay::to_host(client, CONTAINERD_VSOCK_PORT, tag.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fifos_and_log_files_are_opened() {
        let d = std::env::temp_dir().join(format!("kiri-peerio-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("dir")).unwrap();
        let fifo = std::ffi::CString::new(d.join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        fs::write(d.join("file"), b"x").unwrap();
        std::os::unix::fs::symlink("/dev/null", d.join("link")).unwrap();
        let root = fs::File::open(&d).unwrap();
        let rw = libc::O_RDWR | libc::O_NONBLOCK;
        assert!(open_checked(&root, "/fifo", rw, false).is_ok());
        assert!(open_checked(&root, "/file", rw, false).is_err());
        assert!(open_checked(&root, "/dir", rw, false).is_err());
        assert!(open_checked(&root, "/link", rw, false).is_err());
        let log = libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT;
        assert!(open_checked(&root, "/file", log, true).is_ok());
        assert!(open_checked(&root, "/new.log", log, true).is_ok());
        assert!(open_checked(&root, "/fifo", log, true).is_err());
        // A device node is refused by its type, before any open.
        let slash = fs::File::open("/").unwrap();
        assert!(open_checked(&slash, "/dev/null", rw, false).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn cgroups_name_their_container() {
        let id = "a".repeat(64);
        assert!(belongs(&format!("0::/kiri/{id}\n"), &id));
        assert!(belongs(&format!("0::/kiri/{id}/sub\n"), &id));
        assert!(!belongs(&format!("0::/kiri/{}\n", "b".repeat(64)), &id));
        assert!(!belongs("0::/\n", &id));
        assert!(!belongs(&format!("0::/other/{id}\n"), &id));
        // Only directly under Kiri's own cgroup: not a `kiri/<id>` a user
        // made in a subtree delegated to them.
        assert!(!belongs(&format!("0::/system.slice/kiri/{id}\n"), &id));
        assert!(!belongs(&format!("0::/user.slice/user-1000.slice/user@1000.service/kiri/{id}\n"), &id));
        assert!(!belongs(&format!("0::/kiri-x/{id}\n"), &id));
        let host = "/system.slice/kiri.service/kiri";
        assert_eq!(container_of(&format!("0::{host}/{id}\n"), host), Some(id.as_str()));
        assert_eq!(container_of(&format!("0::{host}/{id}/init\n"), host), Some(id.as_str()));
        assert_eq!(container_of(&format!("0::/kiri/{id}\n"), host), None);
        assert_eq!(container_of(&format!("0::{host}x/{id}\n"), host), None);
        assert_eq!(container_of(&format!("0::{host}/{}\n", "z".repeat(64)), host), None);
    }
}

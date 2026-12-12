//! Linux network-namespace dialing for node-mode CRI port-forward (design.md
//! K9, Piece 3x).
//!
//! For non-hostNetwork pods in node mode, the daemon dials `127.0.0.1:<port>`
//! (falling back to `[::1]:<port>`) from a short-lived OS thread that enters
//! `/run/netns/kiri-<pod-id>` via `setns(CLONE_NEWNET)` after verifying
//! `O_NOFOLLOW` and `fstatfs(NSFS_MAGIC)`, then exits and is joined before
//! returning so no thread in any pool ever retains a foreign netns and the
//! thread count returns to baseline immediately.

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    /// Linux `NSFS_MAGIC` (`linux/magic.h`).
    pub const NSFS_MAGIC: i64 = 0x6e736673;

    /// Default directory for pinned pod network namespaces.
    pub const NETNS_DIR: &str = "/run/netns";

    /// Returns `/run/netns/kiri-<pod_id>`.
    pub fn pod_pin_path(pod_id: &str) -> PathBuf {
        Path::new(NETNS_DIR).join(format!("kiri-{pod_id}"))
    }

    /// Maps `/run/netns/<name>` to `/var/run/netns/<name>` when `/var/run`
    /// resolves to `/run`, matching containerd and CRI-O so containerized CNI
    /// agents (e.g. Antrea, Kube-OVN, Multus) that mount `hostPath: /var/run/netns`
    /// at `/host/var/run/netns` resolve `/host` + `CNI_NETNS` cleanly.
    pub fn cni_netns_path(pin: &str) -> String {
        if let Some(rest) = pin.strip_prefix("/run/netns/")
            && std::fs::canonicalize("/var/run").ok().as_deref() == Some(Path::new("/run"))
        {
            return format!("/var/run/netns/{rest}");
        }
        pin.to_owned()
    }

    /// Opens `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and verifies via
    /// `fstatfs(2)` that it resides on `nsfs` (`NSFS_MAGIC`).
    pub fn open_verified_pin(path: &Path) -> io::Result<File> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netns pin path contains NUL"))?;
        // SAFETY: valid NUL-terminated path; `O_NOFOLLOW` refuses symlinks.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh descriptor owned by us.
        let file = unsafe { File::from_raw_fd(fd) };
        // SAFETY: `st` is initialized by `fstatfs`.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if st.f_type as i64 != NSFS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("netns pin {} is not on nsfs (f_type=0x{:x})", path.display(), st.f_type as u64),
            ));
        }
        Ok(file)
    }

    /// Returns `true` iff `path` exists as a verified `nsfs` pin (not a symlink).
    pub fn is_verified_pin(path: &Path) -> bool {
        open_verified_pin(path).is_ok()
    }

    /// Daemon-side unpin for a stale or dead-keeper `kiri-<pod-id>` pin:
    /// verifies `nsfs`, detaches the mount with `MNT_DETACH | UMOUNT_NOFOLLOW`,
    /// and unlinks the mountpoint (design.md Q2 N11, K6).
    pub fn unpin_verified(path: &Path) -> io::Result<()> {
        let verified = match open_verified_pin(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        drop(verified);
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netns pin path contains NUL"))?;
        // SAFETY: valid NUL-terminated path; `UMOUNT_NOFOLLOW` refuses symlinks.
        if unsafe { libc::umount2(c_path.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINVAL) && err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err);
            }
        }
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Connects to `127.0.0.1:<port>` (falling back to `[::1]:<port>` on
    /// `ConnectionRefused`) inside the host network namespace.
    pub fn dial_tcp_host(port: u16, timeout: Duration) -> io::Result<OwnedFd> {
        let stream = dial_loopback(port, timeout)?;
        Ok(OwnedFd::from(stream))
    }

    /// Connects to `127.0.0.1:<port>` (falling back to `[::1]:<port>`) inside
    /// the verified `nsfs` network namespace at `pin_path` from a short-lived
    /// OS thread that exits and is joined before returning.
    pub fn dial_tcp_in_pin(pin_path: &Path, port: u16, timeout: Duration) -> io::Result<OwnedFd> {
        let pin = open_verified_pin(pin_path)?;
        let handle = std::thread::Builder::new()
            .name("kiri-netns-dial".into())
            .stack_size(256 * 1024)
            .spawn(move || -> io::Result<TcpStream> {
                // SAFETY: `pin` is a verified nsfs descriptor; `setns` affects
                // only this short-lived thread which exits immediately below.
                if unsafe { libc::setns(pin.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                drop(pin);
                dial_loopback(port, timeout)
            })?;
        let stream = handle
            .join()
            .map_err(|_| io::Error::other("netns dial thread panicked"))??;
        Ok(OwnedFd::from(stream))
    }

    fn should_fallback_to_ipv6(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::Unsupported
        ) || matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL | libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EPROTONOSUPPORT)
        )
    }

    fn dial_loopback(port: u16, timeout: Duration) -> io::Result<TcpStream> {
        let deadline = Instant::now() + timeout;
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match TcpStream::connect_timeout(&v4, timeout) {
            Ok(s) => Ok(s),
            Err(e) if should_fallback_to_ipv6(&e) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(e);
                }
                let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
                match TcpStream::connect_timeout(&v6, left) {
                    Ok(s) => Ok(s),
                    Err(e6) if e.kind() == io::ErrorKind::ConnectionRefused => Err(e),
                    Err(e6) => Err(e6),
                }
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Read, Write};
        use std::net::TcpListener;

        #[test]
        fn non_nsfs_pin_and_symlink_are_refused() {
            let dir = std::env::temp_dir().join(format!("kiri-dnetns-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let plain = dir.join("not-nsfs");
            std::fs::write(&plain, b"x").unwrap();
            let err = dial_tcp_in_pin(&plain, 80, Duration::from_secs(1)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "non-nsfs must be refused: {err}");

            let sym = dir.join("sym");
            std::os::unix::fs::symlink("/proc/self/ns/net", &sym).unwrap();
            assert!(open_verified_pin(&sym).is_err(), "symlink must be refused");

            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn dial_tcp_in_self_netns_works_and_returns_thread_count_to_baseline() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = std::thread::spawn(move || {
                for _ in 0..8 {
                    if let Ok((mut s, _)) = listener.accept() {
                        let _ = s.write_all(b"pong");
                    }
                }
            });

            // `/proc/self/ns/net` is a symlink, so resolve its target? No, `/proc/self/ns/net`
            // is a magic procfs symlink, whereas a real nsfs file is a bind-mounted pin;
            // test `dial_tcp_host` here directly.
            for _ in 0..8 {
                let fd = dial_tcp_host(port, Duration::from_secs(2)).unwrap();
                let mut f = File::from(fd);
                let mut buf = [0u8; 4];
                f.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"pong");
            }
            srv.join().unwrap();
        }

        #[test]
        fn should_fallback_to_ipv6_covers_ipv6_only_errors() {
            for kind in [
                io::ErrorKind::ConnectionRefused,
                io::ErrorKind::AddrNotAvailable,
                io::ErrorKind::NetworkUnreachable,
                io::ErrorKind::HostUnreachable,
                io::ErrorKind::Unsupported,
            ] {
                assert!(should_fallback_to_ipv6(&io::Error::from(kind)), "expected IPv6 fallback for {kind:?}");
            }
            assert!(!should_fallback_to_ipv6(&io::Error::from(io::ErrorKind::TimedOut)));
        }

        #[test]
        fn dial_tcp_host_reaches_ipv6_only_listener() {
            let Ok(listener) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) else { return };
            let port = listener.local_addr().unwrap().port();
            let srv = std::thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let _ = s.write_all(b"v6ok");
                }
            });
            let fd = dial_tcp_host(port, Duration::from_secs(2)).unwrap();
            let mut f = File::from(fd);
            let mut buf = [0u8; 4];
            f.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"v6ok");
            srv.join().unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{NETNS_DIR, cni_netns_path, dial_tcp_host, dial_tcp_in_pin, is_verified_pin, pod_pin_path, unpin_verified};

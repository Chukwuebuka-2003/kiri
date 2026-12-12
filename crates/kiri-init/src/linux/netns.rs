//! Pod network namespace pinning for per-pod keepers (design.md Q2, N11,
//! Piece 4c).
//!
//! Each non-hostNetwork pod gets a bind-mounted network namespace pin at
//! `/run/netns/kiri-<64-hex pod id>` so CNI plugins and `ip netns list` see it,
//! the holder and containers can join it safely (`O_NOFOLLOW` + `NSFS_MAGIC`),
//! and the daemon can dial into it for port-forward (`3x`).

use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::sys;

/// Default directory where `ip netns` and CNI plugins expect network namespace pins.
pub const NETNS_DIR: &str = "/run/netns";

/// Linux `NSFS_MAGIC` (`linux/magic.h`).
pub const NSFS_MAGIC: i64 = 0x6e736673;

/// Returns `<netns_dir>/kiri-<pod_id>`.
pub fn pin_path(netns_dir: &Path, pod_id: &str) -> PathBuf {
    netns_dir.join(format!("kiri-{pod_id}"))
}

/// Ensures `netns_dir` exists as a real directory (never a symlink) and is a
/// shared mount point (bind-mounted onto itself if not already mounted, then
/// marked `MS_SHARED`), matching `ip netns add` and containerd.
pub fn ensure_shared_netns_dir(netns_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::symlink_metadata(netns_dir) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("netns dir {} is not a real directory", netns_dir.display()),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = netns_dir.parent() {
                fs::create_dir_all(parent)?;
            }
            match fs::DirBuilder::new().mode(0o755).create(netns_dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            let md = fs::symlink_metadata(netns_dir)?;
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("netns dir {} is not a real directory", netns_dir.display()),
                ));
            }
        }
        Err(e) => return Err(e),
    }

    let c_dir = CString::new(netns_dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netns dir contains NUL"))?;
    let already_mounted = fs::read_to_string("/proc/self/mountinfo")
        .is_ok_and(|m| super::is_mounted_at(&m, netns_dir));
    if !already_mounted {
        // SAFETY: valid NUL-terminated path; bind-mounting `netns_dir` onto itself.
        sys::check(
            unsafe { libc::mount(c_dir.as_ptr(), c_dir.as_ptr(), std::ptr::null(), libc::MS_BIND | libc::MS_REC, std::ptr::null()) } as _,
            "bind-mount netns dir onto itself",
        )?;
    }
    // SAFETY: valid NUL-terminated mountpoint path; making propagation shared.
    sys::check(
        unsafe { libc::mount(std::ptr::null(), c_dir.as_ptr(), std::ptr::null(), libc::MS_SHARED, std::ptr::null()) } as _,
        "mark netns dir shared",
    )?;
    Ok(())
}

/// Opens a pinned netns file with `O_NOFOLLOW | O_CLOEXEC` and verifies via
/// `fstatfs(2)` that it is backed by `nsfs` (`NSFS_MAGIC`).
pub fn open_verified_pin(path: &Path) -> io::Result<File> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netns path contains NUL"))?;
    // SAFETY: valid NUL-terminated path; `O_NOFOLLOW` refuses symlinks.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh open descriptor we own.
    let file = unsafe { File::from_raw_fd(fd) };
    verify_nsfs_fd(file.as_raw_fd(), path)?;
    Ok(file)
}

/// Verifies that an open file descriptor lives on `nsfs` (`NSFS_MAGIC`).
pub fn verify_nsfs_fd(fd: RawFd, path: &Path) -> io::Result<()> {
    // SAFETY: `st` is initialized by `fstatfs`.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if st.f_type as i64 != NSFS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("netns pin {} is not on nsfs (f_type=0x{:x})", path.display(), st.f_type as u64),
        ));
    }
    Ok(())
}

/// Creates and pins a new network namespace for `pod_id` at
/// `<netns_dir>/kiri-<pod_id>`, bringing `lo` up inside it.
///
/// Refuses planted symlinks or pre-existing files (`O_EXCL | O_NOFOLLOW`).
/// The short-lived pin child closes all inherited descriptors (including the
/// keeper's lock file, M2.1) before unsharing the network namespace.
pub fn pin(netns_dir: &Path, pod_id: &str) -> io::Result<(PathBuf, u64)> {
    if !kiri_proto::is_valid_pod_id(pod_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid pod id: {pod_id:?}")));
    }
    ensure_shared_netns_dir(netns_dir)?;
    let target = pin_path(netns_dir, pod_id);
    let c_target = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netns pin path contains NUL"))?;

    // Atomically create the mount-target file, refusing symlinks or pre-existing files.
    // SAFETY: valid NUL-terminated path with `O_CREAT | O_EXCL | O_NOFOLLOW`.
    let mnt_fd = unsafe {
        libc::open(
            c_target.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_RDONLY | libc::O_CLOEXEC,
            0o444,
        )
    };
    if mnt_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: closing the fresh mount-target file descriptor.
    unsafe { libc::close(mnt_fd) };

    let res = pin_mount_child(&target, &c_target);
    if res.is_err() {
        let _ = fs::remove_file(&target);
    }
    res
}

fn pin_mount_child(target: &Path, c_target: &CString) -> io::Result<(PathBuf, u64)> {
    let (ready_r, ready_w) = make_cloexec_pipe()?;
    let (done_r, done_w) = make_cloexec_pipe()?;
    let rw_fd = ready_w.as_raw_fd();
    let dr_fd = done_r.as_raw_fd();
    // SAFETY: sysconf takes no pointers.
    let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(1024, 65536) as RawFd;

    // SAFETY: fork a short-lived child that drops all inherited descriptors
    // (including keeper lock), calls `unshare(CLONE_NEWNET)` and brings `lo` up.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: close every inherited descriptor except `rw_fd` and `dr_fd`
        // so the keeper's flock and ctl.sock are never held by the pin child.
        unsafe {
            close_except_two(3, rw_fd, dr_fd, max_fd);
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        }
        sys::set_proc_name(c"kiri-netns-pin");
        let setup = (|| -> io::Result<()> {
            // SAFETY: unshare only our own network namespace.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
            bring_lo_up()
        })();
        match setup {
            Ok(()) => write_all_fd(rw_fd, &[0u8]),
            Err(e) => {
                let msg = e.to_string();
                let mut out = Vec::with_capacity(1 + msg.len().min(256));
                out.push(1u8);
                out.extend_from_slice(&msg.as_bytes()[..msg.len().min(256)]);
                write_all_fd(rw_fd, &out);
                // SAFETY: exit immediately without running parent destructors.
                unsafe { libc::_exit(1) };
            }
        }
        // SAFETY: close ready pipe so parent observes EOF after status byte,
        // then wait until parent closes `done_w` or kills us.
        unsafe {
            libc::close(rw_fd);
            let mut b = [0u8; 1];
            let _ = libc::read(dr_fd, b.as_mut_ptr().cast(), 1);
            libc::_exit(0);
        }
    }

    drop(ready_w);
    drop(done_r);

    let mut status = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        // SAFETY: reading from our own pipe.
        let n = unsafe { libc::read(ready_r.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        if n > 0 {
            status.extend_from_slice(&chunk[..n as usize]);
        } else if n == 0 {
            break;
        } else if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else {
            break;
        }
    }

    let mount_res: io::Result<()> = if status.first() != Some(&0) {
        let detail = if status.len() > 1 {
            String::from_utf8_lossy(&status[1..]).into_owned()
        } else {
            "netns pin child failed".to_owned()
        };
        Err(io::Error::other(detail))
    } else {
        let md = fs::symlink_metadata(target)?;
        if md.file_type().is_symlink() || !md.file_type().is_file() {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "netns pin target replaced"))
        } else {
            let src = CString::new(format!("/proc/{child}/ns/net")).expect("no NUL");
            // SAFETY: bind-mounting `/proc/<child>/ns/net` onto our verified target file.
            sys::check(
                unsafe { libc::mount(src.as_ptr(), c_target.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) } as _,
                "bind-mount netns pin",
            )
            .map(drop)
        }
    };

    // Release and reap the pin child unconditionally.
    drop(done_w);
    // SAFETY: killing and reaping our own pin child.
    unsafe {
        libc::kill(child, libc::SIGKILL);
        let mut wst: libc::c_int = 0;
        loop {
            let r = libc::waitpid(child, &mut wst, 0);
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
    }

    mount_res?;

    let verified = open_verified_pin(target)?;
    let inode = verified.metadata()?.ino();
    Ok((target.to_path_buf(), inode))
}

/// Unmounts (with `MNT_DETACH | UMOUNT_NOFOLLOW`) and removes
/// `<netns_dir>/kiri-<pod_id>`. Idempotent when already absent; refuses
/// symlinks.
pub fn unpin(netns_dir: &Path, pod_id: &str) -> io::Result<()> {
    if !kiri_proto::is_valid_pod_id(pod_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid pod id: {pod_id:?}")));
    }
    let target = pin_path(netns_dir, pod_id);
    unpin_path(&target)
}

/// Unpins a specific pin file path after refusing symlinks and verifying
/// `nsfs` before unmounting.
pub fn unpin_path(target: &Path) -> io::Result<()> {
    let md = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if md.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to unpin symlink {}", target.display()),
        ));
    }
    if open_verified_pin(target).is_ok() {
        let c_target = CString::new(target.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netns pin path contains NUL"))?;
        // SAFETY: valid NUL-terminated non-symlink nsfs mountpoint.
        if unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } != 0 {
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
                return Err(err);
            }
        }
    }
    match fs::remove_file(target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Brings the `lo` loopback interface up in the current network namespace.
fn bring_lo_up() -> io::Result<()> {
    // SAFETY: plain socket + SIOCGIFFLAGS/SIOCSIFFLAGS ioctls on `lo`.
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if sock < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;
        let res = (|| -> io::Result<()> {
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
                return Err(io::Error::last_os_error());
            }
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &mut ifr) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        libc::close(sock);
        res
    }
}

fn make_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: valid 2-fd array for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh open descriptors owned by us.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) {
    while !data.is_empty() {
        // SAFETY: valid slice and open fd.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n > 0 {
            data = &data[n as usize..];
        } else if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else {
            break;
        }
    }
}

/// Closes all descriptors in `start..=max_fd` except `keep_a` and `keep_b`.
unsafe fn close_except_two(start: RawFd, keep_a: RawFd, keep_b: RawFd, max_fd: RawFd) {
    let (lo, hi) = if keep_a <= keep_b { (keep_a, keep_b) } else { (keep_b, keep_a) };
    // Try close_range(2) on the up to 3 gaps; fall back to a loop if unavailable.
    let mut ranges: [(u32, u32); 3] = [(0, 0); 3];
    let mut count = 0usize;
    if lo > start {
        ranges[count] = (start as u32, (lo - 1) as u32);
        count += 1;
    }
    if hi > lo + 1 {
        ranges[count] = ((lo + 1) as u32, (hi - 1) as u32);
        count += 1;
    }
    if hi < u32::MAX as RawFd {
        ranges[count] = ((hi + 1) as u32, u32::MAX);
        count += 1;
    }
    let mut used_close_range = true;
    for &(a, b) in &ranges[..count] {
        if a <= b && unsafe { libc::syscall(libc::SYS_close_range, a, b, 0u32) } != 0 {
            used_close_range = false;
            break;
        }
    }
    if !used_close_range {
        for fd in start..=max_fd {
            if fd != keep_a && fd != keep_b {
                unsafe { libc::close(fd) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_unpin_refuses_symlinks_and_verifies_nsfs() {
        // Requires root (mount + unshare CLONE_NEWNET). Skip gracefully if unprivileged.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = PathBuf::from(format!("/tmp/kiri-netns-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let pod_a = "a".repeat(64);
        let pod_b = "b".repeat(64);

        // 1. Planted symlink at pin path is refused.
        let sym_target = pin_path(&dir, &pod_a);
        std::os::unix::fs::symlink("/proc/self/ns/net", &sym_target).unwrap();
        assert!(pin(&dir, &pod_a).is_err(), "planted symlink must be refused by pin");
        assert!(open_verified_pin(&sym_target).is_err(), "open_verified_pin must refuse symlink");
        assert!(unpin(&dir, &pod_a).is_err(), "unpin must refuse symlink");
        fs::remove_file(&sym_target).unwrap();

        // 2. Non-nsfs regular file fails open_verified_pin.
        let plain = dir.join("plain-file");
        fs::write(&plain, b"not nsfs").unwrap();
        assert!(open_verified_pin(&plain).is_err(), "regular file must fail NSFS_MAGIC check");

        // 3. Normal pin succeeds, creates nsfs mount with non-zero inode, and unpin removes it cleanly.
        let (pinned, ino) = pin(&dir, &pod_b).unwrap();
        assert_eq!(pinned, pin_path(&dir, &pod_b));
        assert!(ino > 0);
        let f = open_verified_pin(&pinned).unwrap();
        assert_eq!(f.metadata().unwrap().ino(), ino);
        drop(f);

        // Duplicate pin for same pod fails cleanly.
        assert!(pin(&dir, &pod_b).is_err());

        // Unpin removes it and is idempotent.
        unpin(&dir, &pod_b).unwrap();
        assert!(!pinned.exists());
        unpin(&dir, &pod_b).unwrap();

        // Tear down our test dir's self bind-mount.
        let _ = sys::umount_lazy(&dir);
        let _ = fs::remove_dir_all(&dir);
    }
}

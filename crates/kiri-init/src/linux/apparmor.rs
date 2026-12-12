//! AppArmor: the profile a container's process runs under. The engine sends
//! it, on a Linux host with AppArmor enabled only, as the `apparmor` line of
//! the host options (see `hostopts`); with no line the process keeps the
//! agent's own (unconfined), as everywhere else.
//!
//! The kernel takes the request through the process's own attribute files:
//! `exec <profile>` in `attr/apparmor/exec` switches at the next `execve`,
//! `changeprofile <profile>` in `attr/apparmor/current` switches at once.
//! Kernels before 5.8 have only the older `attr/exec` and `attr/current`.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// `statfs.f_type` of procfs.
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}
const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

/// Opens a thread attribute file strictly inside procfs without crossing any
/// mount boundary or following any symlink (blocks CVE-2025-52881 bind-mount
/// redirection over `/proc/thread-self/attr/*`).
fn open_proc_attr(rel: &str) -> io::Result<File> {
    // SAFETY: open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC) is safe.
    let pfd = unsafe { libc::open(c"/proc".as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if pfd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    let proc_dir = unsafe { OwnedFd::from_raw_fd(pfd) };
    // SAFETY: fstatfs on a descriptor we own.
    let pst = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::fstatfs(proc_dir.as_raw_fd(), &mut st) != 0 {
            return Err(io::Error::last_os_error());
        }
        st
    };
    #[allow(clippy::unnecessary_cast)]
    if pst.f_type as i64 != PROC_SUPER_MAGIC {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "/proc is not procfs"));
    }
    let c_rel = CString::new(rel).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let how = OpenHow {
        flags: (libc::O_WRONLY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: openat2 with valid C string and OpenHow struct.
    let fd = unsafe { libc::syscall(libc::SYS_openat2, proc_dir.as_raw_fd(), c_rel.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

/// The request for `profile`: which attribute file, and what to write.
/// `now`: switch at once (for the agent's own init, which never calls
/// `execve`); otherwise at the next `execve`.
pub fn request(profile: &str, now: bool) -> (&'static str, String) {
    if now { ("current", format!("changeprofile {profile}")) } else { ("exec", format!("exec {profile}")) }
}

/// Asks the kernel to put this thread under `profile` (see [`request`]).
/// Opens `{pid}/task/{tid}/attr/...` via `openat2(RESOLVE_BENEATH|RESOLVE_NO_XDEV|
/// RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` and verifies `PROC_SUPER_MAGIC`
/// so neither a volume nor a bind-mounted procfs file can redirect the write.
pub fn apply(profile: &str, now: bool) -> io::Result<()> {
    let (file, text) = request(profile, now);
    // SAFETY: getpid and gettid have no preconditions.
    let pid = unsafe { libc::getpid() };
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    let mut f = match open_proc_attr(&format!("{pid}/task/{tid}/attr/apparmor/{file}")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => open_proc_attr(&format!("{pid}/task/{tid}/attr/{file}"))?,
        r => r?,
    };
    // SAFETY: fstatfs fills a zeroed struct for a descriptor we own.
    let st = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::fstatfs(f.as_raw_fd(), &mut st) != 0 {
            return Err(io::Error::last_os_error());
        }
        st
    };
    #[allow(clippy::unnecessary_cast)]
    if st.f_type as i64 != PROC_SUPER_MAGIC {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the AppArmor attribute file is not on procfs"));
    }
    // One write: the kernel reads the whole request from it.
    f.write_all(text.as_bytes()).map_err(|e| match e.raw_os_error() {
        Some(libc::ENOENT) => io::Error::new(e.kind(), format!("AppArmor profile {profile:?} is not loaded")),
        _ => e,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_switches_at_exec_and_the_init_at_once() {
        assert_eq!(request("kiri-default", false), ("exec", "exec kiri-default".to_owned()));
        assert_eq!(request("kiri-default", true), ("current", "changeprofile kiri-default".to_owned()));
    }
}

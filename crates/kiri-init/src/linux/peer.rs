//! `ctl.sock` peer authentication for per-pod keepers (design.md K3, Piece 3k-3a).
//!
//! Every connection accepted on `/run/kiri-keeper/<pod-id>/ctl.sock` must pass
//! four checks before the keeper reads a single byte:
//! 1. `SO_PEERCRED`: effective uid 0 (or our euid in unprivileged unit tests)
//!    and a positive PID.
//! 2. Pidfd binding: `SO_PEERPIDFD` on Linux 6.5+ or `pidfd_open(2)` on older
//!    kernels (such as 5.15), verifying the peer is still alive and its PID
//!    matches the pidfd's `Pid:` line in `/proc/self/fdinfo/<fd>`.
//! 3. Cgroup rule (p13): peer runs in the keeper's own cgroup / `kiri.service`,
//!    or outside every `kubepods*` cgroup, every `kiri*` cgroup, and the pod's
//!    `cgroup_parent` from the keeper record.
//! 4. Executable identity (m8): peer's `/proc/<pid>/exe` `(dev, ino)` equals
//!    either the daemon recorded in the keeper record, or an installed `kiri`
//!    binary owned by uid 0 (or euid) and not writable by group or others.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use kiri_proto::KeeperRecord;

use super::{keeper, sys};

/// Linux `<asm-generic/socket.h>` `SO_PEERPIDFD` (Linux 6.5+, x86_64 & aarch64).
const SO_PEERPIDFD: libc::c_int = 77;

/// Optional environment override for tests to specify an allowed `kiri` binary
/// path beside `/usr/bin/kiri` and `/usr/local/bin/kiri`.
pub const ENV_ALLOWED_BIN: &str = "KIRI_KEEPER_ALLOWED_BIN";

/// A peer that has passed all `ctl.sock` authentication checks.
#[derive(Debug)]
#[allow(dead_code)]
pub struct VerifiedPeer {
    pub pid: u32,
    pub uid: u32,
    pub pidfd: OwnedFd,
    pub exe_dev: u64,
    pub exe_ino: u64,
}

impl VerifiedPeer {
    /// Whether the peer process has not yet exited.
    pub fn is_alive(&self) -> bool {
        sys::pidfd_is_alive(self.pidfd.as_raw_fd())
    }
}

/// Reason a `ctl.sock` peer was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerReject {
    Cred(String),
    Uid { got: u32, want: u32 },
    Exited,
    Pidfd(String),
    Cgroup(String),
    Exe(String),
}

impl std::fmt::Display for PeerReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerReject::Cred(s) => write!(f, "peer cred: {s}"),
            PeerReject::Uid { got, want } => write!(f, "peer uid {got} != {want}"),
            PeerReject::Exited => write!(f, "peer exited before verification completed"),
            PeerReject::Pidfd(s) => write!(f, "peer pidfd: {s}"),
            PeerReject::Cgroup(s) => write!(f, "peer cgroup refused: {s}"),
            PeerReject::Exe(s) => write!(f, "peer exe refused: {s}"),
        }
    }
}

/// Default candidate paths for the installed `kiri` binary, plus any path
/// supplied via `KIRI_KEEPER_ALLOWED_BIN`.
pub fn installed_kiri_paths() -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(3);
    if let Some(p) = std::env::var_os(ENV_ALLOWED_BIN)
        && !p.is_empty()
    {
        out.push(PathBuf::from(p));
    }
    out.push(PathBuf::from("/usr/bin/kiri"));
    out.push(PathBuf::from("/usr/local/bin/kiri"));
    out
}

/// Reads our own unified cgroup v2 path from `/proc/self/cgroup`.
pub fn own_cgroup_path() -> String {
    std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| parse_cgroup2_path(&s))
        .unwrap_or_default()
}

/// Verifies `stream` against `rec`, the keeper's own cgroup `own_cg`, and the
/// allowed installed `kiri` paths.
pub fn verify_peer(
    stream: &UnixStream,
    rec: &KeeperRecord,
    own_cg: &str,
    installed_bins: &[PathBuf],
) -> Result<VerifiedPeer, PeerReject> {
    verify_peer_opts(stream, rec, own_cg, installed_bins, false)
}

/// Internal variant allowing tests to force the `pidfd_open(2)` fallback path
/// (exercising the Linux 5.15 code path even on 6.5+ kernels).
pub fn verify_peer_opts(
    stream: &UnixStream,
    rec: &KeeperRecord,
    own_cg: &str,
    installed_bins: &[PathBuf],
    force_pidfd_open: bool,
) -> Result<VerifiedPeer, PeerReject> {
    let fd = stream.as_raw_fd();
    let cred = get_peer_cred(fd).map_err(|e| PeerReject::Cred(e.to_string()))?;

    // SAFETY: geteuid has no preconditions.
    let want_uid = unsafe { libc::geteuid() };
    if cred.uid != want_uid {
        return Err(PeerReject::Uid { got: cred.uid, want: want_uid });
    }
    if cred.pid <= 0 {
        return Err(PeerReject::Cred(format!("invalid peer pid {}", cred.pid)));
    }
    let pid = cred.pid as u32;

    let pidfd = open_peer_pidfd(fd, pid, force_pidfd_open)?;
    if !sys::pidfd_is_alive(pidfd.as_raw_fd()) {
        return Err(PeerReject::Exited);
    }

    // Confirm the pidfd actually refers to `pid` (defeats PID reuse between
    // accept and pidfd_open on kernels without SO_PEERPIDFD).
    if pidfd_pid(pidfd.as_raw_fd()) != Some(pid) {
        return Err(PeerReject::Exited);
    }

    // Check cgroup rule (p13).
    let raw_cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| PeerReject::Exited)?;
    let peer_cg = parse_cgroup2_path(&raw_cg)
        .ok_or_else(|| PeerReject::Cgroup(format!("no cgroup v2 entry for pid {pid}")))?;
    if !sys::pidfd_is_alive(pidfd.as_raw_fd()) {
        return Err(PeerReject::Exited);
    }
    check_peer_cgroup(&peer_cg, own_cg, &rec.cgroup_parent).map_err(PeerReject::Cgroup)?;

    // Check executable identity (m8): recorded daemon OR trusted installed `kiri`.
    let (exe_dev, exe_ino, exe_uid) = keeper::proc_exe_id(pid).ok_or(PeerReject::Exited)?;
    if !sys::pidfd_is_alive(pidfd.as_raw_fd()) {
        return Err(PeerReject::Exited);
    }
    if want_uid == 0 && exe_uid != 0 && !keeper::is_test_self_exe(exe_dev, exe_ino) {
        return Err(PeerReject::Exe(format!("peer exe owned by uid {exe_uid}, expected 0")));
    }
    let matches_daemon = (exe_dev, exe_ino) == (rec.daemon_dev, rec.daemon_ino) && (rec.daemon_dev != 0 || rec.daemon_ino != 0);
    let matches_installed = !matches_daemon && matches_installed_kiri(exe_dev, exe_ino, want_uid, installed_bins);
    if !matches_daemon && !matches_installed {
        return Err(PeerReject::Exe(format!(
            "peer exe ({exe_dev}:{exe_ino}) matches neither recorded daemon ({}:{}) nor installed kiri",
            rec.daemon_dev, rec.daemon_ino
        )));
    }

    Ok(VerifiedPeer { pid, uid: cred.uid, pidfd, exe_dev, exe_ino })
}

/// Checks whether a verified peer currently holds the exclusive `FLOCK` on
/// `daemon_lock_path` (design.md K3, R4).
pub fn peer_holds_daemon_lock(peer: &VerifiedPeer, daemon_lock_path: &Path) -> bool {
    if !peer.is_alive() {
        return false;
    }
    let holders = keeper::lock_holders(daemon_lock_path);
    holders.contains(&peer.pid) && peer.is_alive()
}

/// Enforces the peer cgroup rule (design.md K3, p13):
/// - Peer in `own_cg` (when `own_cg` is a service/host cgroup like `kiri.service`)
///   or directly in `kiri.service` is allowed.
/// - Any peer inside `kubepods*`, any `kiri*` container cgroup, or the pod's
///   `cgroup_parent` is refused.
/// - Any other host cgroup (e.g. a root shell in `user.slice/...` or `init.scope`)
///   is allowed.
pub fn check_peer_cgroup(peer_cg: &str, own_cg: &str, pod_cgroup_parent: &str) -> Result<(), String> {
    let peer = peer_cg.trim().trim_matches('/');
    let own = own_cg.trim().trim_matches('/');
    let parent = pod_cgroup_parent.trim().trim_matches('/');

    // Allow `kiri.service` explicitly, or matching the keeper's own non-container cgroup.
    let is_kiri_service = peer == "kiri.service" || peer.ends_with("/kiri.service");
    let own_is_container = is_container_cgroup(own, parent);
    if is_kiri_service || (!own.is_empty() && !own_is_container && peer == own) {
        return Ok(());
    }

    if is_container_cgroup(peer, parent) {
        return Err(format!("peer in container cgroup '/{peer}'"));
    }
    Ok(())
}

fn is_container_cgroup(norm_cg: &str, norm_pod_parent: &str) -> bool {
    if !norm_pod_parent.is_empty()
        && (norm_cg == norm_pod_parent || norm_cg.starts_with(&format!("{norm_pod_parent}/")))
    {
        return true;
    }
    for seg in norm_cg.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.starts_with("kubepods") {
            return true;
        }
        if seg.starts_with("kiri") && seg != "kiri.service" {
            return true;
        }
    }
    false
}

fn matches_installed_kiri(exe_dev: u64, exe_ino: u64, want_uid: u32, installed_bins: &[PathBuf]) -> bool {
    for path in installed_bins {
        let Ok(md) = std::fs::metadata(path) else { continue };
        if !md.file_type().is_file() {
            continue;
        }
        if md.uid() != want_uid {
            continue;
        }
        // Must not be writable by group or others (m8).
        if md.mode() & 0o022 != 0 {
            continue;
        }
        if md.dev() == exe_dev && md.ino() == exe_ino {
            return true;
        }
    }
    false
}

fn get_peer_cred(fd: RawFd) -> io::Result<libc::ucred> {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid `ucred` buffer and socket descriptor.
    let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred)
}

fn open_peer_pidfd(sock_fd: RawFd, cred_pid: u32, force_pidfd_open: bool) -> Result<OwnedFd, PeerReject> {
    if !force_pidfd_open {
        let mut pfd: RawFd = -1;
        let mut len = std::mem::size_of::<RawFd>() as libc::socklen_t;
        // SAFETY: `SO_PEERPIDFD` writes a fresh pidfd into `pfd`.
        let r = unsafe { libc::getsockopt(sock_fd, libc::SOL_SOCKET, SO_PEERPIDFD, (&mut pfd as *mut RawFd).cast(), &mut len) };
        if r == 0 && pfd >= 0 {
            // SAFETY: `pfd` is a fresh fd returned by the kernel; mark CLOEXEC.
            unsafe { libc::fcntl(pfd, libc::F_SETFD, libc::FD_CLOEXEC) };
            // SAFETY: ownership transferred to `OwnedFd`.
            return Ok(unsafe { OwnedFd::from_raw_fd(pfd) });
        }
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOPROTOOPT | libc::EINVAL | libc::EOPNOTSUPP)) {
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Err(PeerReject::Exited);
            }
            return Err(PeerReject::Pidfd(err.to_string()));
        }
    }

    sys::pidfd_open(cred_pid).map_err(|e| {
        if e.raw_os_error() == Some(libc::ESRCH) {
            PeerReject::Exited
        } else {
            PeerReject::Pidfd(e.to_string())
        }
    })
}

fn pidfd_pid(pidfd: RawFd) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{pidfd}")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            let pid = rest.trim().parse::<i64>().ok()?;
            return (pid > 0).then_some(pid as u32);
        }
    }
    None
}

fn parse_cgroup2_path(proc_cgroup: &str) -> Option<String> {
    proc_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|s| s.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    fn test_record(daemon_dev: u64, daemon_ino: u64) -> KeeperRecord {
        KeeperRecord {
            pod_id: "a".repeat(64),
            pid: std::process::id(),
            starttime: keeper::proc_starttime(std::process::id()).unwrap_or(1),
            cgroup_parent: "/custom-pods/team-a".to_owned(),
            protocol: kiri_proto::KEEPER_PROTOCOL,
            exe_dev: daemon_dev,
            exe_ino: daemon_ino,
            daemon_dev,
            daemon_ino,
        }
    }

    #[test]
    fn cgroup_rule_allows_service_and_host_shells_and_refuses_containers() {
        let own = "/system.slice/kiri.service";
        let parent = "/custom-pods/team-a";

        // Allowed: same service cgroup, kiri.service, root shell sessions, root.
        for ok in [
            "/system.slice/kiri.service",
            "/kiri.service",
            "/user.slice/user-0.slice/session-1.scope",
            "/init.scope",
            "/",
        ] {
            assert!(check_peer_cgroup(ok, own, parent).is_ok(), "expected allow for {ok}");
        }

        // Refused: kubepods*, kiri* (except kiri.service), and pod cgroup_parent.
        for bad in [
            "/kubepods",
            "/kubepods/burstable/pod1/c1",
            "/kubepods.slice/kubepods-besteffort.slice/cri-c1.scope",
            "/kiri/abcdef",
            "/kiri-pods/abcdef",
            "/kiri.slice/kiri-1234.scope",
            "/custom-pods/team-a",
            "/custom-pods/team-a/ctr1",
        ] {
            assert!(check_peer_cgroup(bad, own, parent).is_err(), "expected refuse for {bad}");
        }
    }

    #[test]
    fn peer_matching_recorded_daemon_passes_on_both_pidfd_paths() {
        let dir = std::env::temp_dir().join(format!("kiri-peer-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let _client = UnixStream::connect(&sock).unwrap();
        let (server, _) = listener.accept().unwrap();

        let (_, _, dev, ino) = keeper::self_identity().unwrap();
        let rec = test_record(dev, ino);
        let own = own_cgroup_path();

        // Both SO_PEERPIDFD (6.5+) and forced pidfd_open (5.15) paths succeed.
        let v1 = verify_peer_opts(&server, &rec, &own, &[], false).unwrap();
        assert_eq!(v1.pid, std::process::id());
        assert!(v1.is_alive());

        let v2 = verify_peer_opts(&server, &rec, &own, &[], true).unwrap();
        assert_eq!(v2.pid, std::process::id());
        assert!(v2.is_alive());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_matching_neither_daemon_nor_installed_kiri_is_refused() {
        let dir = std::env::temp_dir().join(format!("kiri-peer-badexe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let _client = UnixStream::connect(&sock).unwrap();
        let (server, _) = listener.accept().unwrap();

        // Record names a different (dev, ino), and installed list is empty -> refused.
        let rec = test_record(999_999, 888_888);
        let own = own_cgroup_path();
        let err = verify_peer_opts(&server, &rec, &own, &[], false).unwrap_err();
        assert!(matches!(err, PeerReject::Exe(_)), "expected Exe rejection, got {err:?}");

        // Group-writable installed binary copy is also refused.
        let writable = dir.join("kiri-writable");
        std::fs::copy("/proc/self/exe", &writable).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = verify_peer_opts(&server, &rec, &own, &[writable], false).unwrap_err();
        assert!(matches!(err, PeerReject::Exe(_)), "group-writable binary must be refused, got {err:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_that_exits_between_accept_and_check_is_refused_through_pidfd() {
        let dir = std::env::temp_dir().join(format!("kiri-peer-exited-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        // Fork a child that connects to `ctl.sock` and immediately exits so the
        // peer PID is dead before `verify_peer` runs.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let _ = UnixStream::connect(&sock);
            unsafe { libc::_exit(0) };
        }
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };

        let (server, _) = listener.accept().unwrap();
        let (_, _, dev, ino) = keeper::self_identity().unwrap();
        let rec = test_record(dev, ino);
        let own = own_cgroup_path();

        for force_fallback in [false, true] {
            let err = verify_peer_opts(&server, &rec, &own, &[], force_fallback).unwrap_err();
            assert_eq!(err, PeerReject::Exited, "exited peer must be refused (fallback={force_fallback})");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_in_kubepods_like_cgroup_is_refused_on_real_check() {
        let dir = std::env::temp_dir().join(format!("kiri-peer-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let _client = UnixStream::connect(&sock).unwrap();
        let (server, _) = listener.accept().unwrap();
        let (_, _, dev, ino) = keeper::self_identity().unwrap();
        let mut rec = test_record(dev, ino);
        // Set pod's cgroup_parent to our own current cgroup (and pass empty own_cg)
        // so the peer sits inside `rec.cgroup_parent` and must be refused.
        let my_cg = own_cgroup_path();
        if !my_cg.is_empty() && my_cg != "/" {
            rec.cgroup_parent = my_cg;
            let err = verify_peer_opts(&server, &rec, "", &[], false).unwrap_err();
            assert!(matches!(err, PeerReject::Cgroup(_)), "expected Cgroup rejection, got {err:?}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn installed_kiri_binary_with_0755_allows_matching_peer() {
        let dir = std::env::temp_dir().join(format!("kiri-peer-inst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let _client = UnixStream::connect(&sock).unwrap();
        let (server, _) = listener.accept().unwrap();

        // Point installed_bins at `/proc/self/exe` canonical path (if mode 0755)
        // or skip if mode is group-writable.
        if let Ok(exe_path) = std::fs::read_link("/proc/self/exe")
            && let Ok(md) = std::fs::metadata(&exe_path)
            && md.mode() & 0o022 == 0
            && md.uid() == unsafe { libc::geteuid() }
        {
            let rec = test_record(999_999, 888_888); // daemon doesn't match
            let own = own_cgroup_path();
            let v = verify_peer_opts(&server, &rec, &own, &[exe_path], false).unwrap();
            assert_eq!(v.pid, std::process::id());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

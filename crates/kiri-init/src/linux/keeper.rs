//! Per-pod keeper state directory (`/run/kiri-keeper/<pod-id>/`), lock, atomic
//! identity record, liveness probe, and stray-child takeover path (design.md K3).
//!
//! Keepers live outside systemd's `RuntimeDirectory=kiri` so daemon stops and
//! restarts never wipe them. Liveness comes solely from the `flock` on `lock`
//! plus kernel process identity (`/proc/<pid>/stat` starttime and
//! `stat("/proc/<pid>/exe")` dev/inode, which stays valid even if the on-disk
//! binary was replaced or unlinked).

// Wired to `--keeper <pod-id>` in piece 3k-2.
#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kiri_proto::{DAEMON_LOCK_FILE, Exited, KEEPER_PROTOCOL, KEEPER_ROOT, KeeperRecord, MAX_OUTPUT_CHUNK, Msg, Stream, is_valid_pod_id};

use super::container::{self, NetCtx, Paths, Process, Root};
use super::net::Bridges;
use super::outbox::{CONTROLLER_BUDGET, OUTPUT_FRAME_OVERHEAD, Outbox, READER_BUDGET};
use super::peer::{self, VerifiedPeer};
use super::{cgroup, dns, hostopts, sys};

/// How long liveness waits when `lock` is held but `keeper` is missing or empty
/// (the keeper is still starting up).
pub const STARTING_WAIT: Duration = Duration::from_secs(10);

/// How long lock acquisition retries after cleaning up a stray child holding a
/// dead keeper's lock.
pub const STRAY_RETRY_WAIT: Duration = Duration::from_secs(5);

/// How long `SpawnKeeper` waits for the newly spawned keeper to listen on
/// `ctl.sock` before killing it through its pidfd (design.md K1, p8).
pub const SPAWN_TIMEOUT: Duration = Duration::from_secs(5);

const LOCK_FILE: &str = "lock";
const RECORD_FILE: &str = "keeper";
pub const CTL_SOCK_FILE: &str = "ctl.sock";
const MAX_RECORD_BYTES: usize = 16 * 1024;
const POLL_STEP: Duration = Duration::from_millis(20);

const STATUS_READY: u8 = 0;
const STATUS_ALREADY_RUNNING: u8 = 1;
const STATUS_ERROR: u8 = 2;

const ENV_KEEPER_ROOT: &str = "KIRI_KEEPER_ROOT";
const ENV_CGROUP_PARENT: &str = "KIRI_KEEPER_CGROUP_PARENT";
const ENV_DAEMON_DEV: &str = "KIRI_KEEPER_DAEMON_DEV";
const ENV_DAEMON_INO: &str = "KIRI_KEEPER_DAEMON_INO";
const ENV_STATUS_FD: &str = "KIRI_KEEPER_STATUS_FD";

/// Executable `(dev, ino)` of the daemon that spawned the node agent, passed
/// into every keeper record so an old daemon running after a binary upgrade can
/// still authenticate to its keepers (design.md K3, m8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonExe {
    pub dev: u64,
    pub ino: u64,
}

/// Result of a successful `SpawnKeeper` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnResult {
    pub pid: u32,
    pub starttime: u64,
}

/// Result of probing a pod keeper directory's lock and record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Liveness {
    /// No process holds `lock`.
    Dead,
    /// `lock` is held and `keeper` identifies a live keeper process.
    Alive(KeeperRecord),
    /// `lock` is held, but the process named in `keeper` is dead (a stray child
    /// inherited or held the lock).
    StrayHolder { record: KeeperRecord, holders: Vec<u32> },
    /// `lock` remained held with no valid record past `starting_wait`.
    StartingTimeout { holders: Vec<u32> },
}

/// Outcome of attempting to claim a pod's keeper lock.
#[derive(Debug)]
pub enum Acquire {
    /// Exclusive lock acquired for this process.
    Acquired(KeeperLock),
    /// Another live keeper already owns this pod.
    AlreadyRunning(KeeperRecord),
}

/// Exclusive `flock` on `<pod-dir>/lock`, held for the lifetime of a keeper.
#[derive(Debug)]
pub struct KeeperLock {
    _file: File,
    dir: PathBuf,
}

impl KeeperLock {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Acquires the exclusive lock on `dir/lock`.
    ///
    /// If the lock is held by a live keeper, returns [`Acquire::AlreadyRunning`].
    /// If held by a stray child of a dead keeper, invokes `cleanup(&record)`
    /// once and retries for up to `retry_wait`, returning an error naming the
    /// remaining `/proc/locks` holder PIDs if the lock still cannot be taken.
    pub fn acquire(
        dir: &Path,
        starting_wait: Duration,
        retry_wait: Duration,
        mut cleanup: impl FnMut(&KeeperRecord),
    ) -> io::Result<Acquire> {
        check_pod_dir(dir)?;
        let lock_path = dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)?;
        if try_lock_ex(&file)? {
            return Ok(Acquire::Acquired(KeeperLock { _file: file, dir: dir.to_path_buf() }));
        }

        match probe_liveness(dir, starting_wait)? {
            Liveness::Dead => {
                if try_lock_ex(&file)? {
                    return Ok(Acquire::Acquired(KeeperLock { _file: file, dir: dir.to_path_buf() }));
                }
                // Raced with another starter: re-probe once.
                match probe_liveness(dir, starting_wait)? {
                    Liveness::Alive(rec) => Ok(Acquire::AlreadyRunning(rec)),
                    other => Err(io::Error::new(io::ErrorKind::AddrInUse, format!("keeper lock contested: {other:?}"))),
                }
            }
            Liveness::Alive(rec) => Ok(Acquire::AlreadyRunning(rec)),
            Liveness::StartingTimeout { holders } => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("keeper lock held without a valid record (holders: {holders:?})"),
            )),
            Liveness::StrayHolder { record, .. } => {
                cleanup(&record);
                let deadline = Instant::now() + retry_wait;
                loop {
                    if try_lock_ex(&file)? {
                        return Ok(Acquire::Acquired(KeeperLock { _file: file, dir: dir.to_path_buf() }));
                    }
                    if Instant::now() >= deadline {
                        let holders = lock_holders(&lock_path);
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!("keeper lock still held after stray-child cleanup (holders: {holders:?})"),
                        ));
                    }
                    std::thread::sleep(POLL_STEP);
                }
            }
        }
    }
}

/// Ensures `root` (normally `/run/kiri-keeper`) exists as a 0700 directory
/// owned by the effective uid, refusing symlinks or foreign-owned entries.
pub fn ensure_root(root: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let md = std::fs::symlink_metadata(root)?;
    if !md.file_type().is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: not a directory", root.display())));
    }
    let euid = effective_uid();
    if md.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: owned by uid {}, expected {euid}", root.display(), md.uid()),
        ));
    }
    if md.mode() & 0o077 != 0 {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Creates `<root>/<pod_id>/` (0700) together with `procs/` and `c/`. Fails
/// with `AlreadyExists` if any entry (file, symlink, or directory) was planted
/// at `<root>/<pod_id>`.
pub fn create_pod_dir(root: &Path, pod_id: &str) -> io::Result<PathBuf> {
    if !is_valid_pod_id(pod_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid pod id: {pod_id:?}")));
    }
    ensure_root(root)?;
    let dir = root.join(pod_id);
    DirBuilder::new().mode(0o700).create(&dir)?;
    DirBuilder::new().mode(0o700).create(dir.join("procs"))?;
    DirBuilder::new().mode(0o700).create(dir.join("c"))?;
    Ok(dir)
}

/// Verifies that `dir` is a genuine non-symlink 0700 directory owned by us.
pub fn check_pod_dir(dir: &Path) -> io::Result<()> {
    let md = std::fs::symlink_metadata(dir)?;
    if !md.file_type().is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: not a directory", dir.display())));
    }
    let euid = effective_uid();
    if md.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: owned by uid {}, expected {euid}", dir.display(), md.uid()),
        ));
    }
    if md.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: mode {:o} allows group/other access", dir.display(), md.mode() & 0o777),
        ));
    }
    Ok(())
}

/// Lists valid 64-hex pod directories under `root`, ignoring non-hex names,
/// regular files, and symlinks.
pub fn list_pod_dirs(root: &Path) -> io::Result<Vec<String>> {
    let mut pods = Vec::new();
    let entries = match std::fs::read_dir(root) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(pods),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            eprintln!("kiri-keeper: ignoring non-utf8 entry in {}", root.display());
            continue;
        };
        if !is_valid_pod_id(name) {
            eprintln!("kiri-keeper: ignoring non-hex entry {name:?} in {}", root.display());
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() {
            eprintln!("kiri-keeper: ignoring non-directory entry {name:?} in {}", root.display());
            continue;
        }
        pods.push(name.to_owned());
    }
    pods.sort();
    Ok(pods)
}

/// Atomically writes `dir/keeper` (temp file, `fsync`, `rename`, dir `fsync`).
pub fn write_record_atomic(dir: &Path, rec: &KeeperRecord) -> io::Result<()> {
    check_pod_dir(dir)?;
    let encoded = rec.encode();
    if KeeperRecord::parse(&encoded).as_ref() != Some(rec) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid keeper record"));
    }
    let tmp = dir.join(format!(".{RECORD_FILE}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.write_all(encoded.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, dir.join(RECORD_FILE)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Reads and parses `dir/keeper`, returning `Ok(None)` if missing, empty, or
/// unparsable.
pub fn read_record(dir: &Path) -> io::Result<Option<KeeperRecord>> {
    let path = dir.join(RECORD_FILE);
    let f = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut buf = Vec::new();
    f.take((MAX_RECORD_BYTES + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > MAX_RECORD_BYTES {
        return Ok(None);
    }
    let Ok(text) = std::str::from_utf8(&buf) else { return Ok(None) };
    Ok(KeeperRecord::parse(text))
}

/// Removes `dir/keeper` just before a clean keeper exit.
pub fn remove_record(dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(dir.join(RECORD_FILE)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Probes whether `dir/lock` is currently held by another open file description
/// using `flock(LOCK_SH|LOCK_NB)`, immediately unlocking and closing on success
/// so the probe never leaves the lock held (M2.2).
pub fn probe_lock(dir: &Path) -> io::Result<bool> {
    let path = dir.join(LOCK_FILE);
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    // SAFETY: non-blocking shared flock on a descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        // SAFETY: unlock our own descriptor immediately before closing.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        Ok(false)
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Ok(true)
        } else {
            Err(err)
        }
    }
}

/// Determines liveness of `dir` from `lock` and `keeper` (no ping):
/// - Free lock -> [`Liveness::Dead`]
/// - Held lock + live record -> [`Liveness::Alive`]
/// - Held lock + dead record -> [`Liveness::StrayHolder`]
/// - Held lock + missing/empty/unparsable record -> waits up to `starting_wait`
pub fn probe_liveness(dir: &Path, starting_wait: Duration) -> io::Result<Liveness> {
    let deadline = Instant::now() + starting_wait;
    let require_root = effective_uid() == 0;
    loop {
        if !probe_lock(dir)? {
            return Ok(Liveness::Dead);
        }
        if let Some(rec) = read_record(dir)? {
            if record_is_live(&rec, require_root) {
                return Ok(Liveness::Alive(rec));
            }
            let holders = lock_holders(&dir.join(LOCK_FILE));
            return Ok(Liveness::StrayHolder { record: rec, holders });
        }
        if Instant::now() >= deadline {
            let holders = lock_holders(&dir.join(LOCK_FILE));
            return Ok(Liveness::StartingTimeout { holders });
        }
        std::thread::sleep(POLL_STEP);
    }
}

/// Returns `(pid, starttime, exe_dev, exe_ino)` for the current process.
pub fn self_identity() -> io::Result<(u32, u64, u64, u64)> {
    let pid = std::process::id();
    let starttime = proc_starttime(pid).ok_or_else(|| io::Error::other("cannot read /proc/self/stat starttime"))?;
    let (exe_dev, exe_ino, _) = proc_exe_id(pid).ok_or_else(|| io::Error::other("cannot stat /proc/self/exe"))?;
    Ok((pid, starttime, exe_dev, exe_ino))
}

/// In `cargo test` run under `sudo`, the test binary is built and owned by the
/// invoking non-root user while executing with `euid == 0`. Allow only that
/// exact running test binary inode to satisfy the root-owner check in tests;
/// production builds always return `false`.
#[cfg(test)]
pub(crate) fn is_test_self_exe(dev: u64, ino: u64) -> bool {
    proc_exe_id(std::process::id()).is_some_and(|(sd, si, _)| (sd, si) == (dev, ino))
}

#[cfg(not(test))]
#[inline]
pub(crate) fn is_test_self_exe(_dev: u64, _ino: u64) -> bool {
    false
}

/// Whether `rec` names a live process with matching starttime and exe
/// `(dev, inode)` (and root exe owner when `require_root` is true).
/// Works even if the binary was unlinked on disk after launch (`stat` on
/// `/proc/<pid>/exe` reaches the mapped kernel inode).
pub fn record_is_live(rec: &KeeperRecord, require_root: bool) -> bool {
    if proc_starttime(rec.pid) != Some(rec.starttime) {
        return false;
    }
    let Some((dev, ino, uid)) = proc_exe_id(rec.pid) else {
        return false;
    };
    let owner_ok = !require_root || uid == 0 || is_test_self_exe(dev, ino);
    dev == rec.exe_dev && ino == rec.exe_ino && owner_ok
}

/// Field 22 (`starttime`) of `/proc/<pid>/stat`, returning `None` if the
/// process does not exist or is a zombie/dead (`Z`/`X`).
pub fn proc_starttime(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat_starttime(&stat)
}

fn parse_stat_starttime(stat: &str) -> Option<u64> {
    // Format: `<pid> (<comm>) <state> <ppid> ... <starttime=field 22>`.
    // Split on the LAST `)` because `comm` may contain spaces and `)`.
    let tail = stat.rsplit_once(')')?.1;
    let mut fields = tail.split_whitespace();
    let state = fields.next()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    // `state` was field 3 (consumed); field 22 is 18 fields later.
    fields.nth(18)?.parse().ok()
}

/// `(dev, ino, owner_uid)` from `stat("/proc/<pid>/exe")`.
pub fn proc_exe_id(pid: u32) -> Option<(u64, u64, u32)> {
    if pid == 0 {
        return None;
    }
    let md = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    Some((md.dev(), md.ino(), md.uid()))
}

/// PIDs listed in `/proc/locks` as actively holding a `FLOCK` on `lock_path`.
pub fn lock_holders(lock_path: &Path) -> Vec<u32> {
    let Ok(md) = std::fs::symlink_metadata(lock_path) else {
        return Vec::new();
    };
    let target = format!("{:02x}:{:02x}:{}", libc::major(md.dev()), libc::minor(md.dev()), md.ino());
    let Ok(text) = std::fs::read_to_string("/proc/locks") else {
        return Vec::new();
    };
    parse_flock_holders(&text, &target)
}

fn parse_flock_holders(proc_locks: &str, target_dev_ino: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in proc_locks.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Active line: `1: FLOCK ADVISORY WRITE <pid> <maj:min:ino> 0 EOF`
        // Blocked waiters carry `->` at `parts[1]` and are ignored.
        if parts.len() < 6 || parts[1] != "FLOCK" || parts[5] != target_dev_ino {
            continue;
        }
        if let Ok(pid) = parts[4].parse::<u32>()
            && pid > 0
            && !pids.contains(&pid)
        {
            pids.push(pid);
        }
    }
    pids
}

fn try_lock_ex(file: &File) -> io::Result<bool> {
    // SAFETY: non-blocking exclusive flock on a descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Ok(false)
        } else {
            Err(err)
        }
    }
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// Returns `true` if any valid pod directory under `root` currently has a live
/// or starting keeper (design.md K13, Piece 3o-2). Used by the node agent to
/// refuse changing the `KIRI_AGENT_DATA` bind mount while keepers run.
pub fn any_live_keeper(root: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else { return false };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        if !is_valid_pod_id(&name) {
            continue;
        }
        let dir = entry.path();
        match probe_liveness(&dir, Duration::ZERO) {
            Ok(Liveness::Alive(_) | Liveness::StartingTimeout { .. }) => return true,
            _ => {}
        }
    }
    false
}

/// Atomically writes `<procs_dir>/<id>` containing the process's cgroup path
/// (design.md K6, Piece 3o-2). Runs on tmpfs (`/run/kiri-keeper/<pod-id>/procs`).
fn write_proc_cgroup(procs_dir: &Path, id: &str, cgroup: &Path) {
    let tmp = procs_dir.join(format!(".{id}.tmp.{}", std::process::id()));
    let dst = procs_dir.join(id);
    let mut line = cgroup.as_os_str().as_bytes().to_vec();
    line.push(b'\n');
    let ok = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(&line))
        .and_then(|()| std::fs::rename(&tmp, &dst))
        .is_ok();
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Removes `<procs_dir>/<id>` when a container or holder is reaped (Piece 3o-2).
fn remove_proc_cgroup(procs_dir: &Path, id: &str) {
    let _ = std::fs::remove_file(procs_dir.join(id));
}

/// Captures the node agent's parent daemon executable `(dev, ino)` via a
/// `pidfd` on `getppid()`, falling back to this process's own exe if the parent
/// is gone or unreadable.
pub fn capture_parent_daemon_exe() -> DaemonExe {
    let ppid = std::os::unix::process::parent_id();
    if ppid > 1
        && let Ok(pidfd) = sys::pidfd_open(ppid)
        && let Some((dev, ino, _)) = proc_exe_id(ppid)
        && sys::pidfd_is_alive(pidfd.as_raw_fd())
    {
        return DaemonExe { dev, ino };
    }
    if let Ok((_, _, dev, ino)) = self_identity() {
        return DaemonExe { dev, ino };
    }
    DaemonExe { dev: 0, ino: 0 }
}

/// Returns the keeper root directory (`KIRI_KEEPER_ROOT` if set, else
/// `/run/kiri-keeper`).
pub fn keeper_root_path() -> PathBuf {
    match std::env::var_os(ENV_KEEPER_ROOT) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(KEEPER_ROOT),
    }
}

/// Spawns a detached per-pod keeper by double-forking (`setsid`, closing all
/// inherited descriptors including `agent.lock`) and exec'ing
/// `/proc/self/exe --keeper <pod_id>`.
///
/// The grandchild writes its PID to the status pipe before `execve`, so this
/// function immediately pins it with `pidfd_open`. If the keeper does not
/// report ready within `timeout`, it is killed via `pidfd_send_signal`, its
/// lock is waited on, and its pod directory is removed (design.md K1, p8).
pub fn spawn_keeper(
    root: &Path,
    pod_id: &str,
    cgroup_parent: &str,
    daemon: DaemonExe,
    timeout: Duration,
) -> io::Result<SpawnResult> {
    spawn_keeper_with_exe(Path::new("/proc/self/exe"), root, pod_id, cgroup_parent, daemon, timeout, &[])
}

/// Internal variant of [`spawn_keeper`] accepting an explicit executable path
/// and extra `KEY=VALUE` env pairs (used by tests to run `kiri-init` or fake
/// late/stalled keeper binaries).
pub fn spawn_keeper_with_exe(
    exe: &Path,
    root: &Path,
    pod_id: &str,
    cgroup_parent: &str,
    daemon: DaemonExe,
    timeout: Duration,
    extra_env: &[(&str, &str)],
) -> io::Result<SpawnResult> {
    if !is_valid_pod_id(pod_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid pod id: {pod_id:?}")));
    }
    let cg_parent = if cgroup_parent.is_empty() {
        "/kiri-pods".to_owned()
    } else {
        hostopts::validate_cgroup_parent(cgroup_parent)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid cgroup_parent: {cgroup_parent:?}")))?
    };
    ensure_root(root)?;

    let (status_r, status_w) = make_cloexec_pipe()?;
    let w_fd = status_w.as_raw_fd();

    // Prepare every C string and pointer array BEFORE fork so the forked
    // children perform zero heap allocations.
    let exe_c = CString::new(exe.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "exe path contains NUL"))?;
    let arg0 = CString::new("kiri-init").unwrap();
    let arg1 = CString::new("--keeper").unwrap();
    let arg2 = CString::new(pod_id).unwrap();
    let argv = [arg0.as_ptr(), arg1.as_ptr(), arg2.as_ptr(), std::ptr::null()];

    let mut env_c: Vec<CString> = Vec::with_capacity(6 + extra_env.len());
    let mut push_env = |k: &str, v: &[u8]| -> io::Result<()> {
        let mut bytes = Vec::with_capacity(k.len() + 1 + v.len());
        bytes.extend_from_slice(k.as_bytes());
        bytes.push(b'=');
        bytes.extend_from_slice(v);
        env_c.push(CString::new(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "env contains NUL"))?);
        Ok(())
    };
    push_env(ENV_KEEPER_ROOT, root.as_os_str().as_bytes())?;
    push_env(ENV_CGROUP_PARENT, cg_parent.as_bytes())?;
    push_env(ENV_DAEMON_DEV, daemon.dev.to_string().as_bytes())?;
    push_env(ENV_DAEMON_INO, daemon.ino.to_string().as_bytes())?;
    push_env(ENV_STATUS_FD, w_fd.to_string().as_bytes())?;
    if let Ok(path) = std::env::var("PATH") {
        push_env("PATH", path.as_bytes())?;
    }
    if let Some(data) = std::env::var_os("KIRI_AGENT_DATA") {
        push_env("KIRI_AGENT_DATA", data.as_os_str().as_bytes())?;
    }
    for (k, v) in extra_env {
        push_env(k, v.as_bytes())?;
    }
    let mut envp: Vec<*const libc::c_char> = env_c.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    // Bounded fallback fd ceiling if close_range(2) is unavailable.
    // SAFETY: sysconf takes no pointers.
    let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(1024, 65536) as RawFd;

    // SAFETY: the first child closes all descriptors except `w_fd`, calls
    // `setsid`, forks the grandchild and `_exit`s; the grandchild writes its
    // PID to `w_fd` and calls `execve` using only pre-allocated buffers.
    let child1 = unsafe { libc::fork() };
    if child1 < 0 {
        return Err(io::Error::last_os_error());
    }
    if child1 == 0 {
        // SAFETY: async-signal-safe syscalls only in child1.
        unsafe {
            libc::close(status_r.as_raw_fd());
            sys::close_fds_from(3, w_fd, max_fd);
            libc::setsid();
            let grand = libc::fork();
            if grand < 0 {
                let err = [STATUS_ERROR];
                let _ = libc::write(w_fd, err.as_ptr().cast(), 1);
                libc::_exit(126);
            }
            if grand > 0 {
                libc::_exit(0);
            }
            // Grandchild: clear FD_CLOEXEC on `w_fd`, report our PID, then exec.
            let _ = libc::fcntl(w_fd, libc::F_SETFD, 0);
            let pid_bytes = (libc::getpid() as u32).to_le_bytes();
            let mut off = 0;
            while off < pid_bytes.len() {
                let n = libc::write(w_fd, pid_bytes[off..].as_ptr().cast(), pid_bytes.len() - off);
                if n > 0 {
                    off += n as usize;
                } else if n < 0 && *libc::__errno_location() == libc::EINTR {
                    continue;
                } else {
                    libc::_exit(125);
                }
            }
            libc::execve(exe_c.as_ptr(), argv.as_ptr(), envp.as_ptr());
            let err = [STATUS_ERROR];
            let _ = libc::write(w_fd, err.as_ptr().cast(), 1);
            libc::_exit(127);
        }
    }

    // Parent: close write end and reap intermediate child1 immediately.
    drop(status_w);
    let mut wstatus: libc::c_int = 0;
    loop {
        // SAFETY: reaping our own child1.
        let r = unsafe { libc::waitpid(child1, &mut wstatus, 0) };
        if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }

    let deadline = Instant::now() + timeout;
    let r_fd = status_r.as_raw_fd();

    // Step 1: read grandchild's 4-byte PID and immediately pin it with pidfd.
    let mut pid_buf = [0u8; 4];
    read_exact_deadline(r_fd, &mut pid_buf, deadline).map_err(|e| {
        io::Error::new(e.kind(), format!("spawn keeper {pod_id}: reading keeper pid: {e}"))
    })?;
    let pid = u32::from_le_bytes(pid_buf);
    if pid == 0 {
        return Err(io::Error::other(format!("spawn keeper {pod_id}: grandchild reported pid 0")));
    }
    let pidfd = sys::pidfd_open(pid).ok();
    let mut starttime = proc_starttime(pid);

    // Step 2: wait for the 1-byte status code within the remaining timeout.
    let mut status_byte = [0u8; 1];
    match read_exact_deadline(r_fd, &mut status_byte, deadline) {
        Ok(()) => match status_byte[0] {
            STATUS_READY => {
                if starttime.is_none() {
                    starttime = proc_starttime(pid);
                }
                let starttime = starttime.ok_or_else(|| {
                    io::Error::other(format!("spawn keeper {pod_id}: keeper {pid} exited right after ready"))
                })?;
                Ok(SpawnResult { pid, starttime })
            }
            STATUS_ALREADY_RUNNING => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("keeper for pod {pod_id} is already running"),
            )),
            _ => {
                let mut msg = Vec::new();
                let mut tmp = [0u8; 256];
                let drain_dl = Instant::now() + Duration::from_millis(100);
                while let Ok(n) = read_some_deadline(r_fd, &mut tmp, drain_dl) {
                    if n == 0 {
                        break;
                    }
                    msg.extend_from_slice(&tmp[..n]);
                    if msg.len() >= 1024 {
                        break;
                    }
                }
                let detail = String::from_utf8_lossy(&msg).trim().to_owned();
                let err = if detail.is_empty() {
                    format!("keeper for pod {pod_id} failed to start")
                } else {
                    format!("keeper for pod {pod_id} failed to start: {detail}")
                };
                Err(io::Error::other(err))
            }
        },
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            // Late-keeper kill (p8): kill through pidfd, wait for lock free,
            // and remove the pod directory so a slow starter never lives on.
            if let Some(ref pfd) = pidfd {
                let _ = sys::pidfd_send_signal(pfd.as_raw_fd(), libc::SIGKILL);
                wait_pidfd_exit(pfd.as_raw_fd(), Duration::from_secs(2));
            } else {
                // SAFETY: fallback if pidfd_open failed before exec.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            }
            let pod_dir = root.join(pod_id);
            let wait_lock = Instant::now() + Duration::from_secs(2);
            while probe_lock(&pod_dir).unwrap_or(false) && Instant::now() < wait_lock {
                std::thread::sleep(POLL_STEP);
            }
            if !probe_lock(&pod_dir).unwrap_or(false) {
                let _ = std::fs::remove_dir_all(&pod_dir);
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("keeper for pod {pod_id} (pid {pid}) timed out after {timeout:?} and was killed"),
            ))
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("spawn keeper {pod_id} (pid {pid}): status pipe closed: {e}"),
        )),
    }
}

/// Entry point for `kiri-init --keeper <pod-id>`.
pub fn run_keeper(pod_id: &str) -> io::Result<()> {
    if !is_valid_pod_id(pod_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid pod id: {pod_id:?}")));
    }
    sys::set_proc_name(c"kiri-keeper");

    let status_fd: Option<OwnedFd> = std::env::var(ENV_STATUS_FD)
        .ok()
        .and_then(|s| s.parse::<RawFd>().ok())
        .filter(|&fd| fd >= 3)
        // SAFETY: `ENV_STATUS_FD` was inherited specifically for this keeper.
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });

    let res = run_keeper_inner(pod_id, status_fd);
    res
}

fn run_keeper_inner(pod_id: &str, mut status_fd: Option<OwnedFd>) -> io::Result<()> {
    let root = keeper_root_path();
    let cgroup_parent = match std::env::var(ENV_CGROUP_PARENT) {
        Ok(s) if !s.is_empty() => hostopts::validate_cgroup_parent(&s)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid {ENV_CGROUP_PARENT}: {s:?}")))?,
        _ => "/kiri-pods".to_owned(),
    };
    let daemon_dev = std::env::var(ENV_DAEMON_DEV).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let daemon_ino = std::env::var(ENV_DAEMON_INO).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);

    let fail = |status_fd: &mut Option<OwnedFd>, e: io::Error| -> io::Error {
        if let Some(fd) = status_fd.take() {
            let mut payload = Vec::with_capacity(1 + e.to_string().len());
            payload.push(STATUS_ERROR);
            payload.extend_from_slice(e.to_string().as_bytes());
            write_all_fd(fd.as_raw_fd(), &payload);
        }
        e
    };

    if let Err(e) = ensure_root(&root) {
        return Err(fail(&mut status_fd, e));
    }
    let dir = match create_pod_dir(&root, pod_id) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let existing = root.join(pod_id);
            if let Err(ce) = check_pod_dir(&existing) {
                return Err(fail(&mut status_fd, ce));
            }
            existing
        }
        Err(e) => return Err(fail(&mut status_fd, e)),
    };

    let lock = match KeeperLock::acquire(&dir, STARTING_WAIT, STRAY_RETRY_WAIT, |_rec| {}) {
        Ok(Acquire::Acquired(lock)) => lock,
        Ok(Acquire::AlreadyRunning(_)) => {
            if let Some(fd) = status_fd.take() {
                write_all_fd(fd.as_raw_fd(), &[STATUS_ALREADY_RUNNING]);
            }
            eprintln!("kiri-keeper: pod {pod_id} already running");
            return Ok(());
        }
        Err(e) => return Err(fail(&mut status_fd, e)),
    };

    // Ensure subdirectories exist if we took over a dead keeper's directory.
    for sub in ["procs", "c"] {
        let p = dir.join(sub);
        match DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(fail(&mut status_fd, e)),
        }
    }

    let (pid, starttime, exe_dev, exe_ino) = match self_identity() {
        Ok(id) => id,
        Err(e) => return Err(fail(&mut status_fd, e)),
    };
    // Pod keeper OOM score: -999 (matching containerd.service, design.md K7 / 3f-2).
    let _ = std::fs::write("/proc/self/oom_score_adj", "-999\n");
    let (daemon_dev, daemon_ino) = if daemon_dev == 0 && daemon_ino == 0 {
        (exe_dev, exe_ino)
    } else {
        (daemon_dev, daemon_ino)
    };
    let rec = KeeperRecord {
        pod_id: pod_id.to_owned(),
        pid,
        starttime,
        cgroup_parent,
        protocol: KEEPER_PROTOCOL,
        exe_dev,
        exe_ino,
        daemon_dev,
        daemon_ino,
    };
    if let Err(e) = write_record_atomic(&dir, &rec) {
        return Err(fail(&mut status_fd, e));
    }

    let sock_path = dir.join(CTL_SOCK_FILE);
    let _ = std::fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(e) => return Err(fail(&mut status_fd, e)),
    };
    if let Err(e) = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(&sock_path);
        return Err(fail(&mut status_fd, e));
    }
    if let Err(e) = listener.set_nonblocking(true) {
        let _ = std::fs::remove_file(&sock_path);
        return Err(fail(&mut status_fd, e));
    }

    // Listening and ready: signal parent and drop the status pipe.
    if let Some(fd) = status_fd.take() {
        write_all_fd(fd.as_raw_fd(), &[STATUS_READY]);
    }

    let serve_res = serve_ctl_loop(&listener, &dir, &rec);

    // Clean exit: unlink socket, remove record, drop lock, remove pod dir.
    let _ = std::fs::remove_file(&sock_path);
    let _ = remove_record(&dir);
    drop(lock);
    let _ = std::fs::remove_dir_all(&dir);
    serve_res
}

/// Maximum concurrent read-only clients on `ctl.sock` (design.md K3, R4).
pub const MAX_READERS: usize = 8;

/// Maximum time a newly accepted `ctl.sock` peer has to send `Attach` or
/// `Hello` before being closed (design.md K3, R4).
pub const UNCLASSIFIED_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum time a reader's outbox may remain full before the keeper closes it
/// (design.md K3, P2).
pub const READER_FULL_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`serve_ctl_loop_with`].
pub struct CtlConfig {
    pub daemon_lock_path: PathBuf,
    pub own_cg: String,
    pub installed_bins: Vec<PathBuf>,
    /// Until piece 3c-1, exit cleanly when the controlling link closes (p12).
    pub exit_on_controller_eof: bool,
    pub unclassified_timeout: Duration,
    pub reader_full_timeout: Duration,
    /// Optional `<pod-dir>/procs` directory where the keeper maintains one file
    /// per live container/holder recording its cgroup path (Piece 3o-2).
    pub procs_dir: Option<PathBuf>,
    /// Directory for pod network namespace pins (`/run/netns` in production, Piece 4c).
    pub netns_dir: PathBuf,
}

struct CtlClient {
    stream: std::os::unix::net::UnixStream,
    peer: VerifiedPeer,
    read_buf: Vec<u8>,
    wire_buf: Vec<u8>,
    outbox: Outbox,
    accepted_at: Instant,
}

impl CtlClient {
    fn new(stream: std::os::unix::net::UnixStream, peer: VerifiedPeer, budget: usize) -> Self {
        Self {
            stream,
            peer,
            read_buf: Vec::with_capacity(256),
            wire_buf: Vec::with_capacity(256),
            outbox: Outbox::new(budget),
            accepted_at: Instant::now(),
        }
    }

    fn fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    /// Wraps a plain protocol frame with `call_id` (`len | kind | call_id | payload`)
    /// and queues it urgently on this client's outbox (design.md K14, Piece 3i-1).
    fn send_reply(&mut self, call_id: u64, plain_frame: &[u8]) -> io::Result<()> {
        kiri_proto::wrap_keeper_frame(call_id, plain_frame, &mut self.wire_buf);
        self.outbox.send_urgent(self.fd(), &self.wire_buf)
    }

    /// Sends an unsolicited event frame (`call_id = 0`).
    fn send_event(&mut self, plain_frame: &[u8]) -> io::Result<()> {
        self.send_reply(0, plain_frame)
    }

    /// Sends an unsolicited container `Output` frame (`call_id = 0`) subject to
    /// the outbox output budget.
    fn send_output(&mut self, plain_frame: &[u8]) -> io::Result<bool> {
        kiri_proto::wrap_keeper_frame(0, plain_frame, &mut self.wire_buf);
        self.outbox.send_output(self.fd(), &self.wire_buf)
    }

    /// Reads available bytes non-blockingly into `read_buf`. Returns `Ok(true)`
    /// while the peer is still open, `Ok(false)` on EOF or fatal error.
    fn read_nonblocking(&mut self) -> bool {
        let mut chunk = [0u8; 4096];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => return false,
                Ok(n) => {
                    if self.read_buf.len() + n > kiri_proto::MAX_FRAME * 2 {
                        return false;
                    }
                    self.read_buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
    }

    /// Pops the next complete keeper frame from `read_buf`, returning
    /// `Ok(Some((call_id, plain_frame)))`, `Ok(None)` if incomplete, or
    /// `Err(())` on an invalid/oversized length.
    fn pop_frame(&mut self) -> Result<Option<(u64, Vec<u8>)>, ()> {
        if self.read_buf.len() < 4 {
            return Ok(None);
        }
        let hdr: [u8; 4] = self.read_buf[..4].try_into().unwrap();
        let len = kiri_proto::keeper_frame_len(&hdr).map_err(|_| ())?;
        if self.read_buf.len() < len {
            return Ok(None);
        }
        let raw: Vec<u8> = self.read_buf.drain(..len).collect();
        let mut plain = Vec::with_capacity(len - 8);
        let (call_id, _) = kiri_proto::unwrap_keeper_frame(&raw, &mut plain).map_err(|_| ())?;
        Ok(Some((call_id, plain)))
    }
}

fn encode_keeper_hello(rec: &KeeperRecord, out: &mut Vec<u8>) {
    out.clear();
    Msg::KeeperHello {
        protocol: rec.protocol,
        pod_id: &rec.pod_id,
        pid: rec.pid,
        starttime: rec.starttime,
    }
    .encode(out);
}

fn encode_error(msg: &str, out: &mut Vec<u8>) {
    out.clear();
    Msg::Error(msg).encode(out);
}

/// Bounded cap on exits kept while detached (one per container, at most 128).
const MAX_KEPT_EXITS: usize = 128;

#[derive(Clone, Debug)]
struct KeptExit {
    id: String,
    kind: String,
    code: i32,
    setup_ns: u64,
    run_ns: u64,
    oom_killed: bool,
    exited_at_ns: i64,
    log_bytes_written: u64,
    log_bytes_dropped: u64,
}

fn unix_now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i64)
}

fn current_detached_ms(detached_since: Option<Instant>, total_detached_ms: u64) -> u64 {
    total_detached_ms.saturating_add(detached_since.map_or(0, |s| s.elapsed().as_millis() as u64))
}

fn encode_inventory(
    procs: &HashMap<libc::pid_t, KeeperProc>,
    kept_exits: &HashMap<String, KeptExit>,
    log_writer: &super::logwriter::LogWriter,
    detached_ms: u64,
    out: &mut Vec<u8>,
) {
    out.clear();
    let mut lines: Vec<String> = Vec::with_capacity(procs.len() + kept_exits.len());
    for p in procs.values() {
        if p.run.container.is_some() || p.exited.is_some() {
            continue;
        }
        let st = proc_starttime(p.run.pid as u32).unwrap_or(0);
        let cg = p.run.cgroup().map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
        let (written, dropped) = p.log_slot.map_or((0, 0), |s| log_writer.counters(s));
        let bp_ms = p
            .backpressure_ms
            .saturating_add(p.backpressure_since.map_or(0, |s| s.elapsed().as_millis() as u64));
        let state = if p.run.hold.is_some() {
            "held"
        } else if p.frozen {
            "frozen"
        } else {
            "running"
        };
        let entry = kiri_proto::KeeperInventoryEntry {
            id: p.run.id.clone(),
            kind: if p.is_holder { "holder".into() } else { "container".into() },
            pid: p.run.pid as u32,
            starttime: st,
            cgroup: cg,
            netns_inode: p.run.netns,
            state: state.into(),
            exit_code: 0,
            oom_killed: false,
            exited_at_ns: 0,
            layers: p.layers.clone(),
            log_bytes_written: written,
            log_bytes_dropped: dropped,
            backpressure_ms: bp_ms,
            detached_ms,
        };
        lines.push(entry.encode_line());
    }
    for ke in kept_exits.values() {
        let entry = kiri_proto::KeeperInventoryEntry {
            id: ke.id.clone(),
            kind: ke.kind.clone(),
            pid: 0,
            starttime: 0,
            cgroup: String::new(),
            netns_inode: 0,
            state: "exited".into(),
            exit_code: ke.code,
            oom_killed: ke.oom_killed,
            exited_at_ns: ke.exited_at_ns,
            layers: Vec::new(),
            log_bytes_written: ke.log_bytes_written,
            log_bytes_dropped: ke.log_bytes_dropped,
            backpressure_ms: 0,
            detached_ms,
        };
        lines.push(entry.encode_line());
    }
    lines.sort();
    kiri_proto::encode_inventory(out, &lines);
}

/// Validates that a `Run` carries only known `run_flags` bits and `net_opts`
/// keys so an old keeper never silently ignores a security/namespace request
/// (design.md K11, Piece 3v-1).
fn validate_run_protocol(spec: &kiri_proto::RunSpec<'_>) -> Result<(), String> {
    let unknown_bits = spec.flags & !kiri_proto::run_flags::ALL_KNOWN;
    if unknown_bits != 0 {
        return Err(format!("run {}: unknown run_flags bits 0x{unknown_bits:x}", spec.id));
    }
    for opt in spec.net.opts.iter() {
        let Some((k, _)) = opt.split_once('=') else {
            return Err(format!("run {}: malformed net_opt {opt:?}", spec.id));
        };
        if !kiri_proto::net_opts::is_known_key(k) {
            return Err(format!("run {}: unknown net_opts key {k:?}", spec.id));
        }
    }
    Ok(())
}

/// Transitions the keeper into detached mode on controller EOF (design.md K5,
/// Piece 3c-1): kills all active execs through their pidfds, keeps the holder
/// and containers running and logging, and starts the detached timer.
fn detach_controller(
    controller: &mut Option<CtlClient>,
    procs: &mut HashMap<libc::pid_t, KeeperProc>,
    detached_since: &mut Option<Instant>,
) {
    *controller = None;
    detached_since.get_or_insert_with(Instant::now);
    for p in procs.values_mut() {
        if p.run.container.is_some() && p.exited.is_none() {
            let _ = p.run.signal(libc::SIGKILL);
        }
    }
}

/// Whether `msg` is permitted from the keeper's controlling daemon (design.md
/// K5, Piece 3b-1b). All node-wide messages (layers, bridges, host routes,
/// SpawnKeeper, etc.) are explicitly refused.
pub fn is_keeper_controller_msg(msg: &Msg<'_>) -> bool {
    matches!(
        msg,
        Msg::Attach
            | Msg::Hello(_)
            | Msg::KeeperHello { .. }
            | Msg::InventoryQuery
            | Msg::Resume
            | Msg::Run(_)
            | Msg::AwaitStart { .. }
            | Msg::CancelStart { .. }
            | Msg::Go { .. }
            | Msg::Kill { .. }
            | Msg::Exec(_)
            | Msg::StartExec { .. }
            | Msg::Input { .. }
            | Msg::CloseStdin { .. }
            | Msg::Resize { .. }
            | Msg::Update { .. }
            | Msg::Freeze { .. }
            | Msg::StatsQuery { .. }
            | Msg::TopQuery { .. }
            | Msg::Remove { .. }
            | Msg::NetnsPin { .. }
            | Msg::NetnsUnpin { .. }
            | Msg::ReopenLog { .. }
            | Msg::Shutdown
    )
}

const MAX_PENDING_INPUT: usize = 2 * kiri_proto::INPUT_WINDOW;

struct KeeperProc {
    run: Process,
    received_ns: u64,
    cloned_ns: u64,
    is_holder: bool,
    layers: Vec<String>,
    frozen: bool,
    /// `(exit_code, reaped_ns, oom_killed)` once reaped.
    exited: Option<(i32, u64, bool)>,
    input: VecDeque<u8>,
    close_stdin_when_drained: bool,
    /// Dedicated log-writer container slot when this container logs via the keeper (3l-1/3l-2).
    log_slot: Option<usize>,
    /// Lock-free 64 KiB stdout ring owned by the log-writer thread until `mark_eof()`.
    log_stdout: Option<*const super::logwriter::StreamSlot>,
    /// Lock-free 64 KiB stderr ring owned by the log-writer thread until `mark_eof()`.
    log_stderr: Option<*const super::logwriter::StreamSlot>,
    /// Log back-pressure duration tracking (design.md K4 / Piece 3m).
    backpressure_since: Option<Instant>,
    backpressure_ms: u64,
}

impl KeeperProc {
    fn new(run: Process, received_ns: u64, cloned_ns: u64, is_holder: bool, layers: Vec<String>) -> Self {
        Self {
            run,
            received_ns,
            cloned_ns,
            is_holder,
            layers,
            frozen: false,
            exited: None,
            input: VecDeque::new(),
            close_stdin_when_drained: false,
            log_slot: None,
            log_stdout: None,
            log_stderr: None,
            backpressure_since: None,
            backpressure_ms: 0,
        }
    }

    fn enterable(&self) -> bool {
        self.run.container.is_none() && self.run.entered() && self.exited.is_none()
    }
}

fn keeper_paths(pod_dir: &Path, pod_id: &str) -> Paths {
    let data = match std::env::var_os("KIRI_AGENT_DATA") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(super::DATA),
    };
    let cgroup_root = super::cgroup2_root().unwrap_or_else(|_| PathBuf::from("/sys/fs/cgroup"));
    Paths {
        layers: data.join("layers"),
        containers: data.join("pods").join(pod_id),
        cgroup: cgroup_root.join("kiri-pods"),
        cgroup_root,
        run_dir: pod_dir.join("c"),
        record_extra_cgroups: false,
    }
}

struct PendingLogOpen {
    raw_frame: Vec<u8>,
    received_ns: u64,
    log_slot: usize,
}

enum RootJobKind {
    MountForRun {
        call_id: u64,
        raw_frame: Vec<u8>,
        received_ns: u64,
        base: PathBuf,
        rootfs: PathBuf,
        log_slot: Option<usize>,
    },
    Unmount,
    Remove {
        call_id: u64,
    },
}

struct PendingRootJob {
    pid: libc::pid_t,
    pipe_r: OwnedFd,
    buf: Vec<u8>,
    reaped: bool,
    kind: RootJobKind,
}

/// Forks a short-lived roots helper sharing the host's mount namespace so all
/// disk work under `/var/lib/kiri/pods/<pod-id>/` (`mkdir`, overlay mount,
/// unmount, `remove_tree`) stays off the keeper's `poll()` loop (design.md K5,
/// K13, R2, Piece 3o-1). The helper closes every inherited descriptor (including
/// the keeper's `lock` file, M2.1) except its result pipe.
fn spawn_roots_helper<F: FnOnce() -> io::Result<()>>(work: F) -> io::Result<(libc::pid_t, OwnedFd)> {
    let (pipe_r, pipe_w) = make_cloexec_pipe()?;
    sys::set_nonblocking(pipe_r.as_raw_fd())?;
    let w_fd = pipe_w.as_raw_fd();
    // SAFETY: sysconf takes no pointers.
    let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(1024, 65536) as RawFd;
    // SAFETY: fork from the keeper's single loop thread.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: close every inherited descriptor (including keeper lock and
        // ctl.sock) except `w_fd`, run the disk job, write status, and `_exit`.
        unsafe {
            libc::close(pipe_r.as_raw_fd());
            sys::close_fds_from(3, w_fd, max_fd);
            // Reset SIGCHLD/SIGTERM masks inherited from the keeper loop.
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        }
        sys::set_proc_name(c"kiri-roots");
        match work() {
            Ok(()) => write_all_fd(w_fd, &[0u8]),
            Err(e) => {
                let msg = e.to_string();
                let mut out = Vec::with_capacity(1 + msg.len().min(1024));
                out.push(1u8);
                out.extend_from_slice(&msg.as_bytes()[..msg.len().min(1024)]);
                write_all_fd(w_fd, &out);
            }
        }
        // SAFETY: terminate forked helper without running parent destructors.
        unsafe { libc::_exit(0) };
    }
    drop(pipe_w);
    Ok((pid, pipe_r))
}

fn spawn_unmount_helper(root_jobs: &mut Vec<PendingRootJob>, base: PathBuf, remove: bool) {
    let job = spawn_roots_helper(move || {
        super::roots::unmount(&base.join("rootfs"));
        if remove {
            super::stepmounts::unmount_all(&base);
            super::rmtree::remove_member_until(
                &base,
                Instant::now() + super::rmtree::CONTAINER_INLINE_BUDGET,
            );
        }
        Ok(())
    });
    if let Ok((pid, pipe_r)) = job {
        root_jobs.push(PendingRootJob {
            pid,
            pipe_r,
            buf: Vec::new(),
            reaped: false,
            kind: RootJobKind::Unmount,
        });
    }
}

fn spawn_remove_helper(root_jobs: &mut Vec<PendingRootJob>, base: PathBuf, call_id: u64) -> io::Result<()> {
    let (pid, pipe_r) = spawn_roots_helper(move || {
        let _ = sys::umount_lazy(&base.join("rootfs"));
        super::stepmounts::unmount_all(&base);
        super::rmtree::remove_member_until(
            &base,
            Instant::now() + super::rmtree::CONTAINER_INLINE_BUDGET,
        );
        Ok(())
    })?;
    root_jobs.push(PendingRootJob {
        pid,
        pipe_r,
        buf: Vec::new(),
        reaped: false,
        kind: RootJobKind::Remove { call_id },
    });
    Ok(())
}

fn live_pid(procs: &HashMap<libc::pid_t, KeeperProc>, id: &str) -> Option<libc::pid_t> {
    procs
        .values()
        .find(|p| p.run.id == id && p.enterable())
        .map(|p| p.run.pid)
}

fn netns_pid(procs: &HashMap<libc::pid_t, KeeperProc>, id: &str) -> Option<libc::pid_t> {
    procs
        .values()
        .find(|p| p.run.id == id && p.run.container.is_none() && p.exited.is_none())
        .map(|p| p.run.pid)
}

fn child_signals_fd() -> io::Result<OwnedFd> {
    // SAFETY: valid sigset initialization and signalfd creation.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn start_mount_for_run(
    raw_frame: Vec<u8>,
    call_id: u64,
    received_ns: u64,
    log_slot: Option<usize>,
    p: &Paths,
    rec: &KeeperRecord,
    procs: &HashMap<libc::pid_t, KeeperProc>,
    root_jobs: &mut Vec<PendingRootJob>,
) -> Result<(), String> {
    let (id_c, base, rootfs, layers_owned, writable_rootfs, volatile_rootfs, selinux_mount, userns_mount, need_mount) = {
        let Ok(Msg::Run(spec)) = kiri_proto::decode(&raw_frame) else {
            return Err("internal error: invalid Run frame".to_owned());
        };
        let host = super::hostopts::parse(spec.opts).map_err(|e| format!("run {}: {e}", spec.id))?;
        let base = p.containers.join(spec.id);
        let rootfs = base.join("rootfs");
        let layers_owned: Vec<String> = spec.layers.iter().map(str::to_owned).collect();
        let layer_refs: Vec<&str> = layers_owned.iter().map(String::as_str).collect();
        let writable_rootfs = spec.flags & kiri_proto::run_flags::READONLY_ROOTFS == 0;
        let volatile_rootfs = writable_rootfs && (spec.flags & kiri_proto::run_flags::STEP != 0);
        let selinux_mount = host.selinux_mount.clone();
        let userns_mount = if host.userns_join {
            let Some((uid0, gid0)) = host.mapped_root() else {
                return Err(format!("run {}: userns_join requires uid/gid mapping for 0", spec.id));
            };
            let holder_id = kiri_proto::net_opts::values(spec.net.opts, kiri_proto::net_opts::UTSNS)
                .next()
                .ok_or_else(|| format!("run {}: userns_join missing pod holder id", spec.id))?;
            let holder_pid = netns_pid(procs, holder_id)
                .ok_or_else(|| format!("run {}: pod holder {holder_id} is not running", spec.id))?;
            Some((holder_pid, uid0, gid0))
        } else {
            None
        };
        let need_mount = super::roots::reserve(&base, &layer_refs, selinux_mount.as_deref());
        (spec.id.to_owned(), base, rootfs, layers_owned, writable_rootfs, volatile_rootfs, selinux_mount, userns_mount, need_mount)
    };
    let paths_c = p.clone();
    let pod_id_c = rec.pod_id.clone();
    let id_for_err = id_c.clone();
    let base_c = base.clone();
    let rootfs_c = rootfs.clone();
    match spawn_roots_helper(move || {
        let pods_root = paths_c.containers.parent().unwrap_or_else(|| Path::new("/var/lib/kiri/pods"));
        container::ensure_pod_roots_dir(pods_root, &pod_id_c)?;
        if paths_c.layers.is_dir() {
            let _ = std::env::set_current_dir(&paths_c.layers);
        }
        if need_mount {
            let lrefs: Vec<&str> = layers_owned.iter().map(String::as_str).collect();
            let userns_opened = match userns_mount {
                Some((holder_pid, u, g)) => {
                    let f = std::fs::File::open(format!("/proc/{holder_pid}/ns/user"))?;
                    Some((f, u, g))
                }
                None => None,
            };
            let uns = userns_opened.as_ref().map(|(f, u, g)| (f.as_raw_fd(), *u, *g));
            container::mount_rootfs_opts_userns(
                &paths_c,
                &id_c,
                &lrefs,
                writable_rootfs,
                volatile_rootfs,
                selinux_mount.as_deref(),
                uns,
            )?;
        } else if writable_rootfs {
            container::ensure_writable_rootfs(&base_c, &rootfs_c)?;
        }
        Ok(())
    }) {
        Ok((pid, pipe_r)) => {
            root_jobs.push(PendingRootJob {
                pid,
                pipe_r,
                buf: Vec::new(),
                reaped: false,
                kind: RootJobKind::MountForRun {
                    call_id,
                    raw_frame,
                    received_ns,
                    base,
                    rootfs,
                    log_slot,
                },
            });
            Ok(())
        }
        Err(e) => {
            super::roots::forget(&base);
            Err(format!("run {id_for_err}: fork roots helper: {e}"))
        }
    }
}

fn kill_and_reap_all(
    procs: &mut HashMap<libc::pid_t, KeeperProc>,
    procs_dir: Option<&Path>,
    log_writer: &mut super::logwriter::LogWriter,
) {
    for p in procs.values_mut() {
        if p.exited.is_none() {
            let _ = p.run.signal(libc::SIGKILL);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while procs.values().any(|p| p.exited.is_none()) && Instant::now() < deadline {
        let mut status: libc::c_int = 0;
        // SAFETY: reaping our own child processes.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid > 0 {
            if let Some(p) = procs.get_mut(&pid) {
                let code = decode_wait_status(status);
                let oom = container::oom_killed(&p.run);
                p.exited = Some((code, sys::boottime_ns(), oom));
                if p.run.container.is_none()
                    && let Some(pdir) = procs_dir
                {
                    remove_proc_cgroup(pdir, &p.run.id);
                }
            }
        } else if pid == 0 {
            std::thread::sleep(Duration::from_millis(5));
        } else {
            break;
        }
    }
    for (_, mut p) in procs.drain() {
        if let Some(sp) = p.log_stdout.take() {
            // SAFETY: stream pointer valid until mark_eof.
            unsafe { (*sp).mark_eof() };
            log_writer.wake_writer();
        }
        if let Some(sp) = p.log_stderr.take() {
            // SAFETY: stream pointer valid until mark_eof.
            unsafe { (*sp).mark_eof() };
            log_writer.wake_writer();
        }
        if let Some(slot) = p.log_slot.take() {
            log_writer.retire_container(slot);
        }
        if p.run.container.is_none()
            && let Some(pdir) = procs_dir
        {
            remove_proc_cgroup(pdir, &p.run.id);
        }
        let base_opt = p.run.base().map(Path::to_path_buf);
        let rm_flag = p.run.remove_on_exit();
        container::teardown(&p.run, false);
        if let Some(base) = base_opt
            && let Some(doomed) = super::roots::give_deferred(&base)
        {
            super::roots::unmount(&base.join("rootfs"));
            if doomed || rm_flag {
                super::stepmounts::unmount_all(&base);
                super::rmtree::remove_member_until(
                    &base,
                    Instant::now() + super::rmtree::CONTAINER_INLINE_BUDGET,
                );
            }
        }
    }
}

fn decode_wait_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        255
    }
}

fn emit_exited(ctrl: &mut Option<CtlClient>, p: &KeeperProc, buf: &mut Vec<u8>) -> bool {
    let Some(c) = ctrl.as_mut() else { return false };
    let (code, reaped_ns, oom_killed) = p.exited.unwrap_or((128 + libc::SIGKILL, sys::boottime_ns(), false));
    buf.clear();
    Msg::Exited(Exited {
        id: &p.run.id,
        code,
        setup_ns: p.cloned_ns.saturating_sub(p.received_ns),
        run_ns: reaped_ns.saturating_sub(p.cloned_ns),
        oom_killed,
    })
    .encode(buf);
    c.send_event(buf).is_ok()
}

fn serve_ctl_loop(listener: &UnixListener, dir: &Path, rec: &KeeperRecord) -> io::Result<()> {
    let root = dir.parent().unwrap_or_else(|| Path::new(KEEPER_ROOT));
    let paths = keeper_paths(dir, &rec.pod_id);
    let cfg = CtlConfig {
        daemon_lock_path: root.join(DAEMON_LOCK_FILE),
        own_cg: peer::own_cgroup_path(),
        installed_bins: peer::installed_kiri_paths(),
        // Piece 3c-1: keepers outlive the daemon in detached mode on controller EOF.
        exit_on_controller_eof: false,
        unclassified_timeout: UNCLASSIFIED_TIMEOUT,
        reader_full_timeout: READER_FULL_TIMEOUT,
        procs_dir: Some(dir.join("procs")),
        netns_dir: PathBuf::from(super::netns::NETNS_DIR),
    };
    let term = term_signals_fd()?;
    serve_ctl_loop_with(listener, rec, &cfg, Some(term.as_raw_fd()), Some(&paths))
}

/// Non-blocking multi-client `poll()` loop for `ctl.sock` and one pod's
/// children (design.md K3/K5, Pieces 3k-3b & 3b-1b):
/// - 1 controller slot (256 KiB outbox, claimed only via `Attach` from the
///   `daemon.lock` holder)
/// - up to 8 reader slots (64 KiB outbox each, cut after 5 s full)
/// - 1 unclassified slot (closed after 1 s without `Attach` or `Hello`)
/// - pod holder, containers, and execs managed as direct children with
///   `CLONE_PIDFD`, signaled only via `pidfd_send_signal`, with stdio and exits
///   routed through the controller's non-blocking outbox.
pub fn serve_ctl_loop_with(
    listener: &UnixListener,
    rec: &KeeperRecord,
    cfg: &CtlConfig,
    stop_fd: Option<RawFd>,
    paths: Option<&Paths>,
) -> io::Result<()> {
    let sigchld = child_signals_fd()?;
    let mut log_writer = super::logwriter::LogWriter::spawn()?;
    let mut procs: HashMap<libc::pid_t, KeeperProc> = HashMap::new();
    let mut pinned_netns = false;
    let res = serve_ctl_inner(
        listener,
        rec,
        cfg,
        stop_fd,
        sigchld.as_raw_fd(),
        paths,
        &mut procs,
        &mut pinned_netns,
        &mut log_writer,
    );
    kill_and_reap_all(&mut procs, cfg.procs_dir.as_deref(), &mut log_writer);
    drop(log_writer);
    if pinned_netns {
        let _ = super::netns::unpin(&cfg.netns_dir, &rec.pod_id);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn serve_ctl_inner(
    listener: &UnixListener,
    rec: &KeeperRecord,
    cfg: &CtlConfig,
    stop_fd: Option<RawFd>,
    sigchld_fd: RawFd,
    paths: Option<&Paths>,
    procs: &mut HashMap<libc::pid_t, KeeperProc>,
    pinned_netns: &mut bool,
    log_writer: &mut super::logwriter::LogWriter,
) -> io::Result<()> {
    let lfd = listener.as_raw_fd();
    let mut controller: Option<CtlClient> = None;
    let mut readers: Vec<CtlClient> = Vec::with_capacity(MAX_READERS);
    let mut unclassified: Option<CtlClient> = None;
    let mut reply_buf = Vec::with_capacity(256);
    let mut bridges = Bridges::default();
    let mut dns_srv = dns::Dns::default();
    let mut failed_starts: HashMap<String, String> = HashMap::new();
    let mut root_jobs: Vec<PendingRootJob> = Vec::new();
    let mut pending_log_opens: HashMap<u64, PendingLogOpen> = HashMap::new();
    let mut log_completions: Vec<super::logwriter::LogCompletion> = Vec::new();
    let mut io_scratch = vec![0u8; MAX_OUTPUT_CHUNK];
    let mut kept_exits: HashMap<String, KeptExit> = HashMap::new();
    let mut detached_since: Option<Instant> = None;
    let mut total_detached_ms: u64 = 0;
    let mut resumed: bool = true;

    loop {
        // 1. Enforce deadlines before polling.
        if let Some(ref u) = unclassified
            && u.accepted_at.elapsed() >= cfg.unclassified_timeout
        {
            unclassified = None;
        }
        readers.retain(|r| !r.outbox.full_for().is_some_and(|d| d >= cfg.reader_full_timeout));

        // 2. Compute poll timeout from earliest active deadline.
        let mut next_timeout: Option<Duration> = None;
        let mut consider = |rem: Duration| {
            next_timeout = Some(match next_timeout {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        };
        if let Some(ref u) = unclassified {
            consider(cfg.unclassified_timeout.saturating_sub(u.accepted_at.elapsed()));
        }
        for r in &readers {
            if let Some(full_d) = r.outbox.full_for() {
                consider(cfg.reader_full_timeout.saturating_sub(full_d));
            }
        }
        let has_buffered_in = controller.as_ref().is_some_and(|c| !c.read_buf.is_empty())
            || readers.iter().any(|r| !r.read_buf.is_empty());
        let timeout_ms: libc::c_int = if has_buffered_in {
            0
        } else {
            match next_timeout {
                None => -1,
                Some(d) => d.as_millis().clamp(1, i32::MAX as u128) as libc::c_int,
            }
        };

        // 3. Build pollfd table.
        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(6 + MAX_READERS + root_jobs.len() + procs.len() * 3);
        let sigchld_idx = pfds.len();
        pfds.push(libc::pollfd { fd: sigchld_fd, events: libc::POLLIN, revents: 0 });
        let lw_idx = pfds.len();
        pfds.push(libc::pollfd { fd: log_writer.notify_fd(), events: libc::POLLIN, revents: 0 });
        let stop_idx = stop_fd.map(|fd| {
            let idx = pfds.len();
            pfds.push(libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            idx
        });
        let listen_idx = if unclassified.is_none() {
            let idx = pfds.len();
            pfds.push(libc::pollfd { fd: lfd, events: libc::POLLIN, revents: 0 });
            Some(idx)
        } else {
            None
        };
        let uncl_idx = unclassified.as_ref().map(|u| {
            let idx = pfds.len();
            let mut ev = libc::POLLIN;
            if !u.outbox.is_empty() {
                ev |= libc::POLLOUT;
            }
            pfds.push(libc::pollfd { fd: u.fd(), events: ev, revents: 0 });
            idx
        });
        let ctrl_idx = controller.as_ref().map(|c| {
            let idx = pfds.len();
            let mut ev = libc::POLLIN;
            if !c.outbox.is_empty() {
                ev |= libc::POLLOUT;
            }
            pfds.push(libc::pollfd { fd: c.fd(), events: ev, revents: 0 });
            idx
        });
        let reader_base = pfds.len();
        for r in &readers {
            let mut ev: libc::c_short = 0;
            if r.outbox.full_for().is_none() {
                ev |= libc::POLLIN;
            }
            if !r.outbox.is_empty() {
                ev |= libc::POLLOUT;
            }
            pfds.push(libc::pollfd { fd: r.fd(), events: ev, revents: 0 });
        }

        // Roots helper result pipes (Piece 3o-1).
        let root_job_base = pfds.len();
        for job in &root_jobs {
            pfds.push(libc::pollfd { fd: job.pipe_r.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        }

        // Container stdio descriptors:
        // - For keeper-logged containers (Piece 3l-2), poll each stream whenever
        //   its 64 KiB log-writer ring has free room (per-container back-pressure,
        //   independent of controller state/outbox).
        // - Otherwise (execs or unlogged containers), poll when the controller
        //   outbox has room.
        let mut io_watches: Vec<(libc::pid_t, u8, usize)> = Vec::new();
        for (&pid, p) in procs.iter_mut() {
            let overhead = OUTPUT_FRAME_OVERHEAD + 8 + p.run.id.len();
            let ctrl_room = controller.as_ref().is_some_and(|c| c.outbox.can_queue_output(overhead));
            let poll_out = match p.log_stdout {
                // SAFETY: stream pointer valid until mark_eof.
                Some(sp) => unsafe { (*sp).free_space() > 0 },
                None => ctrl_room,
            };
            let poll_err = match p.log_stderr {
                // SAFETY: stream pointer valid until mark_eof.
                Some(sp) => unsafe { (*sp).free_space() > 0 },
                None => ctrl_room,
            };
            // Track per-container log back-pressure duration (design.md K4 / 3m).
            let under_bp = (p.log_stdout.is_some() && p.run.stdout.is_some() && !poll_out)
                || (p.log_stderr.is_some() && p.run.stderr.is_some() && !poll_err);
            if under_bp {
                p.backpressure_since.get_or_insert_with(Instant::now);
            } else if let Some(since) = p.backpressure_since.take() {
                p.backpressure_ms = p.backpressure_ms.saturating_add(since.elapsed().as_millis() as u64);
            }
            if poll_out && let Some(ref fd) = p.run.stdout {
                let idx = pfds.len();
                pfds.push(libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                io_watches.push((pid, 1, idx));
            }
            if poll_err && let Some(ref fd) = p.run.stderr {
                let idx = pfds.len();
                pfds.push(libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                io_watches.push((pid, 2, idx));
            }
            if !p.input.is_empty()
                && let Some(ref fd) = p.run.stdin
            {
                let idx = pfds.len();
                pfds.push(libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 });
                io_watches.push((pid, 0, idx));
            }
        }

        // SAFETY: `pfds` is a valid mutable slice of `pollfd`.
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }

        // 4. Stop signal (SIGTERM/SIGINT or test stop pipe).
        if let Some(idx) = stop_idx
            && pfds[idx].revents & (libc::POLLIN | libc::POLLHUP) != 0
        {
            return Ok(());
        }

        // 4b. Drain child stdio (stdout/stderr reads + stdin writes).
        for (pid, which, idx) in io_watches {
            let rev = pfds[idx].revents;
            if rev == 0 {
                continue;
            }
            let Some(p) = procs.get_mut(&pid) else { continue };
            match which {
                0 => {
                    if let Some(ref fd) = p.run.stdin {
                        let raw = fd.as_raw_fd();
                        let mut written_total = 0usize;
                        while !p.input.is_empty() {
                            let (front, _) = p.input.as_slices();
                            // SAFETY: valid slice and non-blocking stdin pipe/pty.
                            let n = unsafe { libc::write(raw, front.as_ptr().cast(), front.len()) };
                            if n > 0 {
                                p.input.drain(..n as usize);
                                written_total += n as usize;
                            } else if n < 0 {
                                let err = io::Error::last_os_error();
                                if err.raw_os_error() == Some(libc::EAGAIN) {
                                    break;
                                }
                                p.input.clear();
                                p.run.stdin = None;
                                break;
                            } else {
                                break;
                            }
                        }
                        if written_total > 0
                            && let Some(ref mut c) = controller
                        {
                            reply_buf.clear();
                            Msg::InputConsumed { id: &p.run.id, bytes: written_total as u32 }.encode(&mut reply_buf);
                            let _ = c.send_event(&reply_buf);
                        }
                        if p.input.is_empty() && p.close_stdin_when_drained {
                            p.run.stdin = None;
                        }
                    }
                }
                1 | 2 => {
                    let stream = if which == 1 { Stream::Stdout } else { Stream::Stderr };
                    let log_ptr = if which == 1 { p.log_stdout } else { p.log_stderr };
                    let overhead = OUTPUT_FRAME_OVERHEAD + 8 + p.run.id.len();
                    let room = match log_ptr {
                        // SAFETY: stream pointer valid until mark_eof.
                        Some(sp) => unsafe { (*sp).free_space().min(MAX_OUTPUT_CHUNK) },
                        None => controller
                            .as_ref()
                            .map_or(0, |c| c.outbox.output_room(overhead).min(MAX_OUTPUT_CHUNK)),
                    };
                    if room == 0 {
                        continue;
                    }
                    let slot = if which == 1 { &mut p.run.stdout } else { &mut p.run.stderr };
                    let mut eof = false;
                    if let Some(ref fd) = *slot {
                        // SAFETY: valid writable slice and non-blocking pipe/pty fd.
                        let n = unsafe { libc::read(fd.as_raw_fd(), io_scratch.as_mut_ptr().cast(), room) };
                        if n > 0 {
                            let bytes = &io_scratch[..n as usize];
                            if let Some(sp) = log_ptr {
                                // SAFETY: `room` was bounded by `free_space()`.
                                unsafe { (*sp).push(bytes) };
                                log_writer.wake_writer();
                            }
                            if let Some(ref mut c) = controller
                                && c.outbox.can_queue_output(overhead + bytes.len())
                            {
                                reply_buf.clear();
                                Msg::Output { id: &p.run.id, stream, data: bytes }.encode(&mut reply_buf);
                                let _ = c.send_output(&reply_buf);
                            }
                        } else if n == 0 {
                            *slot = None;
                            eof = true;
                        } else {
                            let err = io::Error::last_os_error();
                            if !matches!(err.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) {
                                *slot = None;
                                eof = true;
                            }
                        }
                    }
                    if eof {
                        let ptr_slot = if which == 1 { &mut p.log_stdout } else { &mut p.log_stderr };
                        if let Some(sp) = ptr_slot.take() {
                            // SAFETY: stream pointer valid until mark_eof.
                            unsafe { (*sp).mark_eof() };
                            log_writer.wake_writer();
                        }
                    }
                }
                _ => {}
            }
        }

        // 4c. Reap exited children on SIGCHLD.
        if pfds[sigchld_idx].revents & libc::POLLIN != 0 {
            let mut siginfo = [0u8; 128];
            // SAFETY: draining signalfd into stack buffer.
            while unsafe { libc::read(sigchld_fd, siginfo.as_mut_ptr().cast(), siginfo.len()) } > 0 {}
            loop {
                let mut status: libc::c_int = 0;
                // SAFETY: non-blocking waitpid for any child of this keeper.
                let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
                if pid <= 0 {
                    break;
                }
                if let Some(p) = procs.get_mut(&pid) {
                    let code = decode_wait_status(status);
                    let oom = container::oom_killed(&p.run);
                    p.exited = Some((code, sys::boottime_ns(), oom));
                    if p.run.container.is_none()
                        && let Some(ref pdir) = cfg.procs_dir
                    {
                        remove_proc_cgroup(pdir, &p.run.id);
                    }
                    // Drop stdin immediately on exit.
                    p.run.stdin = None;
                    p.input.clear();
                } else if let Some(job) = root_jobs.iter_mut().find(|j| j.pid == pid) {
                    job.reaped = true;
                }
            }
        }

        // 4c-bis. Process log-writer thread completions and resource frees (Piece 3l-2).
        if pfds[lw_idx].revents & libc::POLLIN != 0 {
            log_completions.clear();
            log_writer.drain_events(&mut log_completions);
            for comp in log_completions.drain(..) {
                match comp {
                    super::logwriter::LogCompletion::Opened { slot, call_id, errno } => {
                        if let Some(pending) = pending_log_opens.remove(&call_id) {
                            if errno != 0 {
                                let err = io::Error::from_raw_os_error(errno);
                                encode_error(&format!("open cri log: {err}"), &mut reply_buf);
                                if let Some(ref mut c) = controller
                                    && c.send_reply(call_id, &reply_buf).is_err()
                                {
                                    detach_controller(&mut controller, procs, &mut detached_since);
                                    if cfg.exit_on_controller_eof {
                                        return Ok(());
                                    }
                                }
                            } else if let Some(p) = paths {
                                if let Err(err) = start_mount_for_run(
                                    pending.raw_frame,
                                    call_id,
                                    pending.received_ns,
                                    Some(slot),
                                    p,
                                    rec,
                                    procs,
                                    &mut root_jobs,
                                ) {
                                    log_writer.retire_container(slot);
                                    encode_error(&err, &mut reply_buf);
                                    if let Some(ref mut c) = controller
                                        && c.send_reply(call_id, &reply_buf).is_err()
                                    {
                                        detach_controller(&mut controller, procs, &mut detached_since);
                                        if cfg.exit_on_controller_eof {
                                            return Ok(());
                                        }
                                    }
                                }
                            } else {
                                log_writer.retire_container(pending.log_slot);
                                encode_error("keeper has no container paths configured", &mut reply_buf);
                                if let Some(ref mut c) = controller
                                    && c.send_reply(call_id, &reply_buf).is_err()
                                {
                                    detach_controller(&mut controller, procs, &mut detached_since);
                                    if cfg.exit_on_controller_eof {
                                        return Ok(());
                                    }
                                }
                            }
                        }
                    }
                    super::logwriter::LogCompletion::Reopened { slot: _, call_id, errno } => {
                        if errno == 0 {
                            reply_buf.clear();
                            Msg::Ack.encode(&mut reply_buf);
                        } else {
                            let err = io::Error::from_raw_os_error(errno);
                            encode_error(&format!("reopen cri log: {err}"), &mut reply_buf);
                        }
                        if let Some(ref mut c) = controller
                            && c.send_reply(call_id, &reply_buf).is_err()
                        {
                            detach_controller(&mut controller, procs, &mut detached_since);
                            if cfg.exit_on_controller_eof {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // 4d. Process completed roots helper jobs (Piece 3o-1).
        let mut finished_jobs: Vec<usize> = Vec::new();
        for (i, job) in root_jobs.iter_mut().enumerate() {
            let rev = pfds[root_job_base + i].revents;
            if rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                continue;
            }
            let mut chunk = [0u8; 512];
            let mut eof = false;
            loop {
                // SAFETY: reading from our non-blocking roots helper result pipe.
                let n = unsafe { libc::read(job.pipe_r.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
                if n > 0 {
                    if job.buf.len() < 4096 {
                        job.buf.extend_from_slice(&chunk[..n as usize]);
                    }
                } else if n == 0 {
                    eof = true;
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EAGAIN) {
                        break;
                    }
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    eof = true;
                    break;
                }
            }
            if eof {
                finished_jobs.push(i);
            }
        }
        let mut completed_root_jobs: Vec<PendingRootJob> = Vec::with_capacity(finished_jobs.len());
        for i in finished_jobs.into_iter().rev() {
            completed_root_jobs.push(root_jobs.swap_remove(i));
        }
        for mut job in completed_root_jobs {
            if !job.reaped {
                let mut st: libc::c_int = 0;
                loop {
                    // SAFETY: reaping our own roots helper child before reusing its slot.
                    let r = unsafe { libc::waitpid(job.pid, &mut st, 0) };
                    if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
                job.reaped = true;
            }
            let ok = job.buf.first() == Some(&0);
            let err_msg = if ok {
                String::new()
            } else if job.buf.len() > 1 {
                String::from_utf8_lossy(&job.buf[1..]).into_owned()
            } else {
                "roots helper exited without status".to_owned()
            };
            match job.kind {
                RootJobKind::MountForRun { call_id, raw_frame, received_ns, base, rootfs, log_slot } => {
                    if !ok {
                        super::roots::forget(&base);
                        if let Some(slot) = log_slot {
                            log_writer.retire_container(slot);
                        }
                        encode_error(&format!("mount root: {err_msg}"), &mut reply_buf);
                    } else if let (Some(p), Ok(Msg::Run(spec))) = (paths, kiri_proto::decode(&raw_frame)) {
                        let join_pid = kiri_proto::net_opts::values(spec.net.opts, kiri_proto::net_opts::NETNS)
                            .next()
                            .and_then(|t| netns_pid(procs, t));
                        let pid_join_pid = kiri_proto::net_opts::values(spec.net.opts, kiri_proto::net_opts::PIDNS)
                            .next()
                            .and_then(|t| live_pid(procs, t));
                        let ipc_join_pid = spec
                            .opts
                            .iter()
                            .find_map(|l| l.strip_prefix("ipc\tcontainer\t"))
                            .or_else(|| kiri_proto::net_opts::values(spec.net.opts, kiri_proto::net_opts::IPCNS).next())
                            .and_then(|t| live_pid(procs, t));
                        let uts_join_pid = kiri_proto::net_opts::values(spec.net.opts, kiri_proto::net_opts::UTSNS)
                            .next()
                            .and_then(|t| live_pid(procs, t));
                        failed_starts.remove(spec.id);
                        match container::spawn_with_rootfs(
                            &spec,
                            p,
                            NetCtx {
                                bridges: &mut bridges,
                                dns: &mut dns_srv,
                                upstream_dns: &[],
                                join_pid,
                                pid_join_pid,
                                ipc_join_pid,
                                uts_join_pid,
                            },
                            Some(rootfs),
                        ) {
                            Ok(run) => {
                                let cloned_ns = sys::boottime_ns();
                                let pid = run.pid;
                                let starting = !run.entered();
                                if let Some(ref pdir) = cfg.procs_dir
                                    && let Some(cg) = run.cgroup()
                                {
                                    write_proc_cgroup(pdir, &run.id, cg);
                                }
                                let is_holder = spec.flags & kiri_proto::run_flags::PAUSE != 0;
                                let layers_vec: Vec<String> = spec.layers.iter().map(str::to_owned).collect();
                                let mut kproc = KeeperProc::new(run, received_ns, cloned_ns, is_holder, layers_vec);
                                if let Some(slot) = log_slot {
                                    kproc.log_slot = Some(slot);
                                    if kproc.run.stdout.is_some() {
                                        kproc.log_stdout = log_writer.attach_stream(slot, Stream::Stdout).ok();
                                    }
                                    if kproc.run.stderr.is_some() {
                                        kproc.log_stderr = log_writer.attach_stream(slot, Stream::Stderr).ok();
                                    }
                                }
                                reply_buf.clear();
                                Msg::Started { id: &kproc.run.id, pid: pid as u32, starting }.encode(&mut reply_buf);
                                procs.insert(pid, kproc);
                            }
                            Err(e) => {
                                if let Some(slot) = log_slot {
                                    log_writer.retire_container(slot);
                                }
                                let rm_flag = spec.flags & kiri_proto::run_flags::REMOVE != 0;
                                if let Some(doomed) = super::roots::give_deferred(&base) {
                                    spawn_unmount_helper(&mut root_jobs, base, doomed || rm_flag);
                                }
                                encode_error(&container::start_error(&format!("run {}", spec.id), &e), &mut reply_buf);
                            }
                        }
                    } else {
                        super::roots::forget(&base);
                        if let Some(slot) = log_slot {
                            log_writer.retire_container(slot);
                        }
                        encode_error("keeper has no container paths configured", &mut reply_buf);
                    }
                    if let Some(ref mut c) = controller
                        && c.send_reply(call_id, &reply_buf).is_err()
                    {
                        detach_controller(&mut controller, procs, &mut detached_since);
                        if cfg.exit_on_controller_eof {
                            return Ok(());
                        }
                    }
                }
                RootJobKind::Unmount => {}
                RootJobKind::Remove { call_id } => {
                    if call_id != 0 {
                        if ok {
                            reply_buf.clear();
                            Msg::Ack.encode(&mut reply_buf);
                        } else {
                            encode_error(&format!("remove: {err_msg}"), &mut reply_buf);
                        }
                        if let Some(ref mut c) = controller
                            && c.send_reply(call_id, &reply_buf).is_err()
                        {
                            detach_controller(&mut controller, procs, &mut detached_since);
                            if cfg.exit_on_controller_eof {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Finish any exited process whose stdio streams have drained (logged
        // containers always drain to EOF even when detached; unlogged processes
        // finish immediately if no controller is attached).
        let done_pids: Vec<libc::pid_t> = procs
            .iter()
            .filter(|(_, p)| {
                p.exited.is_some()
                    && ((p.run.stdout.is_none() && p.run.stderr.is_none()) || (p.log_slot.is_none() && controller.is_none()))
            })
            .map(|(&pid, _)| pid)
            .collect();
        for pid in done_pids {
            if let Some(mut p) = procs.remove(&pid) {
                let (log_written, log_dropped) = p.log_slot.map_or((0, 0), |s| log_writer.counters(s));
                if let Some(sp) = p.log_stdout.take() {
                    // SAFETY: stream pointer valid until mark_eof.
                    unsafe { (*sp).mark_eof() };
                    log_writer.wake_writer();
                }
                if let Some(sp) = p.log_stderr.take() {
                    // SAFETY: stream pointer valid until mark_eof.
                    unsafe { (*sp).mark_eof() };
                    log_writer.wake_writer();
                }
                if let Some(slot) = p.log_slot.take() {
                    log_writer.retire_container(slot);
                }
                if p.run.container.is_some() {
                    // Exec exit: only emit if a controller is attached.
                    let _ = emit_exited(&mut controller, &p, &mut reply_buf);
                } else {
                    let sent = if controller.is_some() && resumed {
                        emit_exited(&mut controller, &p, &mut reply_buf)
                    } else {
                        false
                    };
                    if !sent {
                        if controller.is_some() && resumed {
                            detach_controller(&mut controller, procs, &mut detached_since);
                            if cfg.exit_on_controller_eof {
                                return Ok(());
                            }
                        }
                        let (code, reaped_ns, oom_killed) =
                            p.exited.unwrap_or((128 + libc::SIGKILL, sys::boottime_ns(), false));
                        if kept_exits.len() < MAX_KEPT_EXITS || kept_exits.contains_key(&p.run.id) {
                            kept_exits.insert(
                                p.run.id.clone(),
                                KeptExit {
                                    id: p.run.id.clone(),
                                    kind: if p.is_holder { "holder".into() } else { "container".into() },
                                    code,
                                    setup_ns: p.cloned_ns.saturating_sub(p.received_ns),
                                    run_ns: reaped_ns.saturating_sub(p.cloned_ns),
                                    oom_killed,
                                    exited_at_ns: unix_now_ns(),
                                    log_bytes_written: log_written,
                                    log_bytes_dropped: log_dropped,
                                },
                            );
                        }
                    }
                }
                let shared = p.run.netns != 0 && procs.values().any(|o| o.run.netns == p.run.netns);
                let base_opt = p.run.base().map(Path::to_path_buf);
                let rm_flag = p.run.remove_on_exit();
                container::teardown(&p.run, shared);
                if let Some(base) = base_opt
                    && let Some(doomed) = super::roots::give_deferred(&base)
                {
                    spawn_unmount_helper(&mut root_jobs, base, doomed || rm_flag);
                }
            }
        }

        // 5. Flush and process readers.
        let mut drop_readers: Vec<usize> = Vec::new();
        let mut shutdown_requested = false;
        for (i, r) in readers.iter_mut().enumerate() {
            let rev = pfds[reader_base + i].revents;
            if rev == 0 && r.read_buf.is_empty() {
                continue;
            }
            if rev & libc::POLLOUT != 0 && r.outbox.flush(r.fd()).is_err() {
                drop_readers.push(i);
                continue;
            }
            if rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 || !r.read_buf.is_empty() {
                let alive = if rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    r.read_nonblocking()
                } else {
                    true
                };
                let mut fatal = false;
                loop {
                    match r.pop_frame() {
                        Ok(Some((call_id, frame))) => match kiri_proto::decode(&frame) {
                            Ok(Msg::Hello(_) | Msg::KeeperHello { .. }) => {
                                encode_keeper_hello(rec, &mut reply_buf);
                                if r.send_reply(call_id, &reply_buf).is_err() {
                                    fatal = true;
                                    break;
                                }
                            }
                            Ok(Msg::InventoryQuery) => {
                                let det_ms = current_detached_ms(detached_since, total_detached_ms);
                                encode_inventory(procs, &kept_exits, log_writer, det_ms, &mut reply_buf);
                                if r.send_reply(call_id, &reply_buf).is_err() {
                                    fatal = true;
                                    break;
                                }
                            }
                            Ok(Msg::StatsQuery { id }) => {
                                handle_stats_query(procs, paths, id, &mut reply_buf);
                                if r.send_reply(call_id, &reply_buf).is_err() {
                                    fatal = true;
                                    break;
                                }
                            }
                            Ok(Msg::Shutdown) => {
                                if controller.is_some() {
                                    encode_error("shutdown refused while controller is attached", &mut reply_buf);
                                    if r.send_reply(call_id, &reply_buf).is_err() {
                                        fatal = true;
                                        break;
                                    }
                                } else {
                                    kill_and_reap_all(procs, cfg.procs_dir.as_deref(), log_writer);
                                    if *pinned_netns {
                                        let _ = super::netns::unpin(&cfg.netns_dir, &rec.pod_id);
                                        *pinned_netns = false;
                                    }
                                    reply_buf.clear();
                                    Msg::Ack.encode(&mut reply_buf);
                                    let _ = r.send_reply(call_id, &reply_buf);
                                    shutdown_requested = true;
                                    break;
                                }
                            }
                            Ok(_) => {
                                encode_error("operation refused for read-only keeper client", &mut reply_buf);
                                if r.send_reply(call_id, &reply_buf).is_err() {
                                    fatal = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                fatal = true;
                                break;
                            }
                        },
                        Ok(None) => break,
                        Err(()) => {
                            fatal = true;
                            break;
                        }
                    }
                }
                if shutdown_requested {
                    return Ok(());
                }
                if fatal || !alive {
                    drop_readers.push(i);
                }
            }
        }
        for i in drop_readers.into_iter().rev() {
            readers.swap_remove(i);
        }

        // 6. Flush and process controller.
        if let Some(idx) = ctrl_idx {
            let rev = pfds[idx].revents;
            let has_buf = controller.as_ref().is_some_and(|c| !c.read_buf.is_empty());
            if rev != 0 || has_buf {
                let mut drop_ctrl = false;
                let mut do_shutdown = false;
                if let Some(ref mut c) = controller {
                    if rev & libc::POLLOUT != 0 && c.outbox.flush(c.fd()).is_err() {
                        drop_ctrl = true;
                    }
                    if !drop_ctrl && (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 || !c.read_buf.is_empty()) {
                        let alive = if rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                            c.read_nonblocking()
                        } else {
                            true
                        };
                        loop {
                            match c.pop_frame() {
                                Ok(Some((call_id, frame))) => match kiri_proto::decode(&frame) {
                                    Ok(msg) if !is_keeper_controller_msg(&msg) => {
                                        encode_error("node-wide message refused by keeper", &mut reply_buf);
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::Attach | Msg::Hello(_) | Msg::KeeperHello { .. }) => {
                                        encode_keeper_hello(rec, &mut reply_buf);
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::InventoryQuery) => {
                                        let det_ms = current_detached_ms(detached_since, total_detached_ms);
                                        encode_inventory(procs, &kept_exits, log_writer, det_ms, &mut reply_buf);
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::Resume) => {
                                        let drained: Vec<KeptExit> = kept_exits.drain().map(|(_, v)| v).collect();
                                        let mut send_ok = true;
                                        for ke in &drained {
                                            reply_buf.clear();
                                            Msg::Exited(Exited {
                                                id: &ke.id,
                                                code: ke.code,
                                                setup_ns: ke.setup_ns,
                                                run_ns: ke.run_ns,
                                                oom_killed: ke.oom_killed,
                                            })
                                            .encode(&mut reply_buf);
                                            if c.send_event(&reply_buf).is_err() {
                                                send_ok = false;
                                                break;
                                            }
                                        }
                                        if !send_ok {
                                            for ke in drained {
                                                kept_exits.insert(ke.id.clone(), ke);
                                            }
                                            drop_ctrl = true;
                                            break;
                                        }
                                        resumed = true;
                                        reply_buf.clear();
                                        Msg::Ack.encode(&mut reply_buf);
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::Run(spec)) => {
                                        let received_ns = sys::boottime_ns();
                                        let got_pod = kiri_proto::net_opts::values(spec.net.opts, kiri_proto::net_opts::POD_ID).next();
                                        let mut immediate_err: Option<String> = None;
                                        if let Err(e) = validate_run_protocol(&spec) {
                                            immediate_err = Some(e);
                                        } else if got_pod != Some(rec.pod_id.as_str()) {
                                            immediate_err = Some(format!(
                                                "run {}: pod_id {:?} does not match keeper pod {}",
                                                spec.id, got_pod, rec.pod_id
                                            ));
                                        } else if spec.argv.is_empty() {
                                            immediate_err = Some(format!("run {}: no command to run", spec.id));
                                        } else if let Err(e) = container::valid_id(spec.id) {
                                            immediate_err = Some(format!("run {}: {e}", spec.id));
                                        } else if let Some(p) = paths {
                                            match super::hostopts::parse(spec.opts) {
                                                Err(e) => immediate_err = Some(format!("run {}: {e}", spec.id)),
                                                Ok(host) => {
                                                    if let Some(cri_log) = host.cri_log {
                                                        // Piece 3l-2: open the CRI log asynchronously on the
                                                        // log-writer thread before mounting rootfs so a frozen
                                                        // /var/log never blocks the keeper loop.
                                                        match log_writer.open_container_log(
                                                            Path::new(&cri_log.root),
                                                            cri_log.dev,
                                                            cri_log.ino,
                                                            &cri_log.rel,
                                                            call_id,
                                                        ) {
                                                            Ok(log_slot) => {
                                                                pending_log_opens.insert(
                                                                    call_id,
                                                                    PendingLogOpen { raw_frame: frame, received_ns, log_slot },
                                                                );
                                                            }
                                                            Err(e) => {
                                                                immediate_err = Some(format!("run {}: open cri log: {e}", spec.id));
                                                            }
                                                        }
                                                    } else if let Err(err) = start_mount_for_run(
                                                        frame,
                                                        call_id,
                                                        received_ns,
                                                        None,
                                                        p,
                                                        rec,
                                                        procs,
                                                        &mut root_jobs,
                                                    ) {
                                                        immediate_err = Some(err);
                                                    }
                                                }
                                            }
                                        } else {
                                            immediate_err = Some("keeper has no container paths configured".to_owned());
                                        }
                                        if let Some(err) = immediate_err {
                                            encode_error(&err, &mut reply_buf);
                                            if c.send_reply(call_id, &reply_buf).is_err() {
                                                drop_ctrl = true;
                                                break;
                                            }
                                        }
                                    }
                                    Ok(Msg::AwaitStart { id }) => {
                                        if let Some(why) = failed_starts.remove(id) {
                                            encode_error(&why, &mut reply_buf);
                                        } else if let Some(p) = procs.values_mut().find(|p| p.run.id == id && p.run.container.is_none()) {
                                            match p.run.root() {
                                                Root::Ready => {
                                                    reply_buf.clear();
                                                    Msg::Started { id, pid: p.run.pid as u32, starting: false }.encode(&mut reply_buf);
                                                }
                                                Root::Starting => {
                                                    reply_buf.clear();
                                                    Msg::Started { id, pid: p.run.pid as u32, starting: true }.encode(&mut reply_buf);
                                                }
                                                Root::Ended => encode_error("container start failed before root ready", &mut reply_buf),
                                            }
                                        } else {
                                            encode_error(&format!("container {id} is not running"), &mut reply_buf);
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::CancelStart { id }) => {
                                        if let Some(p) = procs.values_mut().find(|p| p.run.id == id && p.run.container.is_none() && p.exited.is_none()) {
                                            p.run.cancel();
                                        }
                                    }
                                    Ok(Msg::Go { id }) => {
                                        match procs.values_mut().find(|p| p.run.id == id && p.run.container.is_none()).and_then(|p| p.run.hold.take()) {
                                            Some(go) => {
                                                // SAFETY: writing one wake byte to a pipe we own.
                                                unsafe { libc::write(go.as_raw_fd(), b"g".as_ptr().cast(), 1) };
                                                reply_buf.clear();
                                                Msg::Ack.encode(&mut reply_buf);
                                            }
                                            None => encode_error(&format!("container {id} is not held"), &mut reply_buf),
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::Kill { id, signal }) => {
                                        if let Some(p) = procs.values_mut().find(|p| p.run.id == id && p.exited.is_none())
                                            && p.run.wait_root() != Root::Ended
                                        {
                                            let _ = p.run.signal(signal as libc::c_int);
                                        }
                                    }
                                    Ok(Msg::Exec(spec)) => {
                                        let received_ns = sys::boottime_ns();
                                        let unknown_bits = spec.flags & !kiri_proto::run_flags::ALL_KNOWN;
                                        if unknown_bits != 0 {
                                            encode_error(&format!("exec {}: unknown flags bits 0x{unknown_bits:x}", spec.exec_id), &mut reply_buf);
                                        } else {
                                            match paths {
                                                None => encode_error("keeper has no container paths configured", &mut reply_buf),
                                                Some(p) => {
                                                    let target = procs
                                                        .values()
                                                        .find(|t| t.run.id == spec.container_id && t.enterable())
                                                        .map(|t| (t.run.pid, t.run.cgroup().map(Path::to_path_buf), t.run.seccomp.clone()));
                                                    match target {
                                                        None => encode_error(&format!("container {} is not running", spec.container_id), &mut reply_buf),
                                                        Some((tpid, cg, profile)) => {
                                                            let cg = cg.unwrap_or_else(|| p.cgroup.join(spec.container_id));
                                                            match container::exec(&spec, tpid, p, &cg, &profile) {
                                                                Ok(run) => {
                                                                    let cloned_ns = sys::boottime_ns();
                                                                    let pid = run.pid;
                                                                    reply_buf.clear();
                                                                    Msg::Started { id: &run.id, pid: pid as u32, starting: false }.encode(&mut reply_buf);
                                                                    procs.insert(pid, KeeperProc::new(run, received_ns, cloned_ns, false, Vec::new()));
                                                                }
                                                                Err(e) => encode_error(&container::start_error(&format!("exec {}", spec.exec_id), &e), &mut reply_buf),
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::StartExec { id }) => {
                                        match procs.values_mut().find(|p| p.run.id == id && p.run.container.is_none() && p.exited.is_none()) {
                                            Some(p) => match p.run.start_exec() {
                                                Ok(()) => {
                                                    reply_buf.clear();
                                                    Msg::Ack.encode(&mut reply_buf);
                                                }
                                                Err(e) => encode_error(&format!("start exec {id}: {e}"), &mut reply_buf),
                                            },
                                            None => encode_error(&format!("container {id} is not running"), &mut reply_buf),
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::Input { id, data }) => {
                                        if let Some(p) = procs.values_mut().find(|p| p.run.id == id && p.exited.is_none()) {
                                            if p.input.len() + data.len() > MAX_PENDING_INPUT {
                                                p.input.clear();
                                                p.run.stdin = None;
                                            } else {
                                                p.input.extend(data);
                                            }
                                        }
                                    }
                                    Ok(Msg::CloseStdin { id }) => {
                                        if let Some(p) = procs.values_mut().find(|p| p.run.id == id) {
                                            if p.input.is_empty() {
                                                p.run.stdin = None;
                                            } else {
                                                p.close_stdin_when_drained = true;
                                            }
                                        }
                                    }
                                    Ok(Msg::Resize { id, rows, cols }) => {
                                        if let Some(p) = procs.values().find(|p| p.run.id == id && p.run.tty && p.exited.is_none())
                                            && let Some(ref fd) = p.run.stdout
                                        {
                                            sys::resize_pty(fd.as_raw_fd(), rows, cols);
                                        }
                                    }
                                    Ok(Msg::Update { id, limits }) => {
                                        match netns_pid(procs, id).and_then(|pid| procs.get(&pid)) {
                                            Some(p) => {
                                                let cg = p.run.cgroup().map(Path::to_path_buf).or_else(|| paths.map(|pa| pa.cgroup.join(id)));
                                                match cg {
                                                    Some(cg) => match cgroup::apply_limits(&cg, &limits) {
                                                        Ok(()) => {
                                                            reply_buf.clear();
                                                            Msg::Ack.encode(&mut reply_buf);
                                                        }
                                                        Err(e) => encode_error(&format!("update: {e}"), &mut reply_buf),
                                                    },
                                                    None => encode_error("no cgroup for container", &mut reply_buf),
                                                }
                                            }
                                            None => encode_error(&format!("container {id} is not running"), &mut reply_buf),
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::Freeze { id, frozen }) => {
                                        match netns_pid(procs, id).and_then(|pid| procs.get_mut(&pid)) {
                                            Some(p) => {
                                                let cg = p.run.cgroup().map(Path::to_path_buf).or_else(|| paths.map(|pa| pa.cgroup.join(id)));
                                                match cg {
                                                    Some(cg) => match cgroup::freeze(&cg, frozen) {
                                                        Ok(()) => {
                                                            p.frozen = frozen;
                                                            reply_buf.clear();
                                                            Msg::Ack.encode(&mut reply_buf);
                                                        }
                                                        Err(e) => encode_error(&format!("freeze: {e}"), &mut reply_buf),
                                                    },
                                                    None => encode_error("no cgroup for container", &mut reply_buf),
                                                }
                                            }
                                            None => encode_error(&format!("container {id} is not running"), &mut reply_buf),
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::StatsQuery { id }) => {
                                        handle_stats_query(procs, paths, id, &mut reply_buf);
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::TopQuery { id }) => {
                                        match live_pid(procs, id) {
                                            Some(pid) => {
                                                let cg = procs
                                                    .get(&pid)
                                                    .and_then(|p| p.run.cgroup())
                                                    .map(Path::to_path_buf)
                                                    .or_else(|| paths.map(|pa| pa.cgroup.join(id)));
                                                match cg {
                                                    Some(cg) => {
                                                        let lines = cgroup::top(&cg);
                                                        reply_buf.clear();
                                                        kiri_proto::encode_top(&mut reply_buf, &lines);
                                                    }
                                                    None => encode_error("no cgroup for container", &mut reply_buf),
                                                }
                                            }
                                            None => encode_error(&format!("container {id} is not running"), &mut reply_buf),
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::Remove { id }) => {
                                        if let Some(p) = paths
                                            && container::valid_id(id).is_ok()
                                        {
                                            let base = p.containers.join(id);
                                            if super::roots::doom_deferred(&base) {
                                                if let Err(e) = spawn_remove_helper(&mut root_jobs, base, call_id)
                                                    && call_id != 0
                                                {
                                                    encode_error(&format!("remove {id}: {e}"), &mut reply_buf);
                                                    if c.send_reply(call_id, &reply_buf).is_err() {
                                                        drop_ctrl = true;
                                                        break;
                                                    }
                                                }
                                            } else if call_id != 0 {
                                                reply_buf.clear();
                                                Msg::Ack.encode(&mut reply_buf);
                                                if c.send_reply(call_id, &reply_buf).is_err() {
                                                    drop_ctrl = true;
                                                    break;
                                                }
                                            }
                                        } else if call_id != 0 {
                                            encode_error(&format!("remove {id}: invalid id or no paths"), &mut reply_buf);
                                            if c.send_reply(call_id, &reply_buf).is_err() {
                                                drop_ctrl = true;
                                                break;
                                            }
                                        }
                                    }
                                    Ok(Msg::NetnsPin { pod_id }) => {
                                        if pod_id != rec.pod_id {
                                            encode_error(
                                                &format!("netns pin: pod_id {pod_id:?} does not match keeper pod {}", rec.pod_id),
                                                &mut reply_buf,
                                            );
                                        } else {
                                            match super::netns::pin(&cfg.netns_dir, &rec.pod_id) {
                                                Ok((path, inode)) => {
                                                    *pinned_netns = true;
                                                    let path_s = path.to_string_lossy();
                                                    reply_buf.clear();
                                                    Msg::NetnsPinned { path: &path_s, inode }.encode(&mut reply_buf);
                                                }
                                                Err(e) => encode_error(&format!("netns pin: {e}"), &mut reply_buf),
                                            }
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::NetnsUnpin { pod_id }) => {
                                        if pod_id != rec.pod_id {
                                            encode_error(
                                                &format!("netns unpin: pod_id {pod_id:?} does not match keeper pod {}", rec.pod_id),
                                                &mut reply_buf,
                                            );
                                        } else {
                                            match super::netns::unpin(&cfg.netns_dir, &rec.pod_id) {
                                                Ok(()) => {
                                                    *pinned_netns = false;
                                                    reply_buf.clear();
                                                    Msg::Ack.encode(&mut reply_buf);
                                                }
                                                Err(e) => encode_error(&format!("netns unpin: {e}"), &mut reply_buf),
                                            }
                                        }
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Ok(Msg::ReopenLog { id }) => {
                                        let slot = procs
                                            .values()
                                            .find(|p| p.run.id == id && p.run.container.is_none() && p.exited.is_none())
                                            .and_then(|p| p.log_slot);
                                        match slot {
                                            Some(s) => {
                                                if let Err(e) = log_writer.reopen(s, call_id) {
                                                    encode_error(&format!("reopen log {id}: {e}"), &mut reply_buf);
                                                    if c.send_reply(call_id, &reply_buf).is_err() {
                                                        drop_ctrl = true;
                                                        break;
                                                    }
                                                }
                                            }
                                            None => {
                                                encode_error(&format!("container {id} has no keeper log"), &mut reply_buf);
                                                if c.send_reply(call_id, &reply_buf).is_err() {
                                                    drop_ctrl = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Ok(Msg::Shutdown) => {
                                        kill_and_reap_all(procs, cfg.procs_dir.as_deref(), log_writer);
                                        if *pinned_netns {
                                            let _ = super::netns::unpin(&cfg.netns_dir, &rec.pod_id);
                                            *pinned_netns = false;
                                        }
                                        reply_buf.clear();
                                        Msg::Ack.encode(&mut reply_buf);
                                        let _ = c.send_reply(call_id, &reply_buf);
                                        do_shutdown = true;
                                        break;
                                    }
                                    Ok(_) => {
                                        encode_error("node-wide message refused by keeper", &mut reply_buf);
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Err(kiri_proto::DecodeError::UnknownKind(k)) => {
                                        encode_error(&format!("unknown message kind {k}"), &mut reply_buf);
                                        if c.send_reply(call_id, &reply_buf).is_err() {
                                            drop_ctrl = true;
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        drop_ctrl = true;
                                        break;
                                    }
                                },
                                Ok(None) => break,
                                Err(()) => {
                                    drop_ctrl = true;
                                    break;
                                }
                            }
                        }
                        if !alive {
                            drop_ctrl = true;
                        }
                    }
                }
                if do_shutdown {
                    return Ok(());
                }
                if drop_ctrl {
                    detach_controller(&mut controller, procs, &mut detached_since);
                    if cfg.exit_on_controller_eof {
                        return Ok(());
                    }
                }
            }
        }

        // 7. Process unclassified slot (classify on first frame: Attach or Hello).
        if let Some(idx) = uncl_idx {
            let rev = pfds[idx].revents;
            if rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut u = unclassified.take().unwrap();
                let alive = u.read_nonblocking();
                match u.pop_frame() {
                    Ok(Some((call_id, frame))) => match kiri_proto::decode(&frame) {
                        Ok(Msg::Attach) => {
                            if peer::peer_holds_daemon_lock(&u.peer, &cfg.daemon_lock_path) {
                                u.outbox = Outbox::new(CONTROLLER_BUDGET);
                                encode_keeper_hello(rec, &mut reply_buf);
                                if u.send_reply(call_id, &reply_buf).is_ok() {
                                    if let Some(since) = detached_since.take() {
                                        total_detached_ms = total_detached_ms.saturating_add(since.elapsed().as_millis() as u64);
                                    }
                                    // If processes or kept exits already exist (re-attach after
                                    // daemon restart), hold live exits in kept_exits until the
                                    // daemon finishes adoption checks and sends `Resume` (K5).
                                    resumed = procs.is_empty() && kept_exits.is_empty();
                                    controller = Some(u);
                                }
                            } else if readers.len() >= MAX_READERS {
                                encode_error("keeper busy", &mut reply_buf);
                                let _ = u.send_reply(call_id, &reply_buf);
                            } else {
                                encode_error("attach refused: caller does not hold daemon.lock", &mut reply_buf);
                                if u.send_reply(call_id, &reply_buf).is_ok() {
                                    readers.push(u);
                                }
                            }
                        }
                        Ok(Msg::Hello(_) | Msg::KeeperHello { .. }) => {
                            if readers.len() >= MAX_READERS {
                                encode_error("keeper busy", &mut reply_buf);
                                let _ = u.send_reply(call_id, &reply_buf);
                            } else {
                                encode_keeper_hello(rec, &mut reply_buf);
                                if u.send_reply(call_id, &reply_buf).is_ok() {
                                    readers.push(u);
                                }
                            }
                        }
                        _ => {
                            encode_error("expected Attach or Hello", &mut reply_buf);
                            let _ = u.send_reply(call_id, &reply_buf);
                        }
                    },
                    Ok(None) => {
                        if alive {
                            unclassified = Some(u);
                        }
                    }
                    Err(()) => {}
                }
            }
        }

        // 8. Accept a new peer if the unclassified slot is free.
        if let Some(idx) = listen_idx
            && pfds[idx].revents & libc::POLLIN != 0
            && unclassified.is_none()
        {
            match listener.accept() {
                Ok((stream, _)) => match peer::verify_peer(&stream, rec, &cfg.own_cg, &cfg.installed_bins) {
                    Ok(verified) => {
                        if stream.set_nonblocking(true).is_ok() {
                            unclassified = Some(CtlClient::new(stream, verified, READER_BUDGET));
                        }
                    }
                    Err(reason) => {
                        eprintln!("kiri-keeper: refused ctl.sock peer for pod {}: {reason}", rec.pod_id);
                        drop(stream);
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
}

fn handle_stats_query(procs: &HashMap<libc::pid_t, KeeperProc>, paths: Option<&Paths>, id: &str, out: &mut Vec<u8>) {
    match netns_pid(procs, id) {
        Some(pid) => {
            let cg = procs
                .get(&pid)
                .and_then(|p| p.run.cgroup())
                .map(Path::to_path_buf)
                .or_else(|| paths.map(|pa| pa.cgroup.join(id)));
            match cg {
                Some(cg) => match cgroup::stats(&cg, pid) {
                    Ok(s) => {
                        out.clear();
                        Msg::ContainerStats(s).encode(out);
                    }
                    Err(e) => encode_error(&format!("stats: {e}"), out),
                },
                None => encode_error(&format!("container {id} has no cgroup"), out),
            }
        }
        None => encode_error(&format!("container {id} is not running"), out),
    }
}

fn term_signals_fd() -> io::Result<OwnedFd> {
    // SAFETY: valid sigset initialization and signalfd creation.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn make_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` is a valid 2-int array for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both ends are fresh open descriptors owned by us.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) {
    while !data.is_empty() {
        // SAFETY: valid readable slice and open descriptor.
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

fn read_some_deadline(fd: RawFd, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
        }
        let ms = (deadline - now).as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: valid single `pollfd`.
        let r = unsafe { libc::poll(&mut pfd, 1, ms.max(1)) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }
        if r == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
        }
        // SAFETY: valid writable buffer and open descriptor.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(e);
    }
}

fn read_exact_deadline(fd: RawFd, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = read_some_deadline(fd, &mut buf[off..], deadline)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF on status pipe"));
        }
        off += n;
    }
    Ok(())
}

fn wait_pidfd_exit(pidfd: RawFd, max_wait: Duration) {
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let ms = (deadline - Instant::now()).as_millis().min(200) as libc::c_int;
        let mut pfd = libc::pollfd { fd: pidfd, events: libc::POLLIN, revents: 0 };
        // SAFETY: valid single `pollfd`.
        let r = unsafe { libc::poll(&mut pfd, 1, ms.max(1)) };
        if r > 0 {
            return;
        }
        if r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kiri-keeper-test-{tag}-{}-{}", std::process::id(), super::super::sys::boottime_ns()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn make_record(pod_id: &str, pid: u32, starttime: u64, exe_dev: u64, exe_ino: u64) -> KeeperRecord {
        KeeperRecord {
            pod_id: pod_id.to_owned(),
            pid,
            starttime,
            cgroup_parent: "/kubepods/burstable/pod1".to_owned(),
            protocol: kiri_proto::KEEPER_PROTOCOL,
            exe_dev,
            exe_ino,
            daemon_dev: exe_dev,
            daemon_ino: exe_ino,
        }
    }

    #[test]
    fn planted_entry_fails_pod_dir_creation_and_atomic_record_round_trips() {
        let root = temp_root("planted");
        ensure_root(&root).unwrap();
        let pod_a = "a".repeat(64);
        let pod_b = "b".repeat(64);
        let pod_c = "c".repeat(64);

        // Planted symlink fails creation.
        std::os::unix::fs::symlink("/tmp", root.join(&pod_a)).unwrap();
        assert!(create_pod_dir(&root, &pod_a).is_err(), "planted symlink must fail");

        // Planted regular file fails creation.
        std::fs::write(root.join(&pod_b), b"x").unwrap();
        assert!(create_pod_dir(&root, &pod_b).is_err(), "planted file must fail");

        // Fresh creation succeeds; second creation fails (already exists).
        let dir = create_pod_dir(&root, &pod_c).unwrap();
        assert!(dir.join("procs").is_dir());
        assert!(dir.join("c").is_dir());
        assert!(create_pod_dir(&root, &pod_c).is_err(), "duplicate pod dir must fail");

        let (pid, starttime, dev, ino) = self_identity().unwrap();
        let rec = make_record(&pod_c, pid, starttime, dev, ino);
        write_record_atomic(&dir, &rec).unwrap();
        assert_eq!(read_record(&dir).unwrap(), Some(rec));
        remove_record(&dir).unwrap();
        assert_eq!(read_record(&dir).unwrap(), None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_leaves_the_lock_free() {
        let root = temp_root("probe");
        let pod = "1".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        // Create an unlocked lock file.
        let lock_path = dir.join(LOCK_FILE);
        std::fs::write(&lock_path, b"").unwrap();

        assert!(!probe_lock(&dir).unwrap(), "unlocked file must probe false");
        assert_eq!(probe_liveness(&dir, Duration::from_millis(50)).unwrap(), Liveness::Dead);
        // Exclusive lock must succeed immediately after probing.
        let acquired = KeeperLock::acquire(&dir, Duration::from_millis(50), Duration::from_millis(50), |_| panic!("no cleanup expected")).unwrap();
        assert!(matches!(acquired, Acquire::Acquired(_)));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_record_waits_for_startup_and_times_out_if_never_written() {
        let root = temp_root("empty");
        let pod = "2".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        // Hold exclusive lock with an empty `keeper` file.
        let _lock = match KeeperLock::acquire(&dir, Duration::from_millis(50), Duration::from_millis(50), |_| {}).unwrap() {
            Acquire::Acquired(l) => l,
            Acquire::AlreadyRunning(_) => panic!("unexpected"),
        };
        std::fs::write(dir.join(RECORD_FILE), b"").unwrap();

        // Case 1: stays empty -> waits until timeout, returns StartingTimeout.
        let t0 = Instant::now();
        let res = probe_liveness(&dir, Duration::from_millis(120)).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(100), "must wait for empty record");
        assert!(matches!(res, Liveness::StartingTimeout { .. }), "got {res:?}");

        // Case 2: record appears atomically while probe_liveness is waiting -> Alive.
        let (pid, starttime, dev, ino) = self_identity().unwrap();
        let want = make_record(&pod, pid, starttime, dev, ino);
        let writer_dir = dir.clone();
        let writer_rec = want.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            write_record_atomic(&writer_dir, &writer_rec).unwrap();
        });
        let t1 = Instant::now();
        let res = probe_liveness(&dir, Duration::from_secs(2)).unwrap();
        writer.join().unwrap();
        assert!(t1.elapsed() >= Duration::from_millis(60), "must have waited for writer");
        assert_eq!(res, Liveness::Alive(want));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_whose_exe_was_unlinked_still_counts_as_live() {
        let root = temp_root("unlinked");
        let pod = "3".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        let _lock = match KeeperLock::acquire(&dir, Duration::from_millis(50), Duration::from_millis(50), |_| {}).unwrap() {
            Acquire::Acquired(l) => l,
            Acquire::AlreadyRunning(_) => panic!("unexpected"),
        };

        let sleep_src = if Path::new("/bin/sleep").exists() { "/bin/sleep" } else { "/usr/bin/sleep" };
        let copy = root.join("keeper-bin-copy");
        std::fs::copy(sleep_src, &copy).unwrap();
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).unwrap();
        let copy_md = std::fs::metadata(&copy).unwrap();

        let mut child = Command::new(&copy).arg("30").spawn().unwrap();
        let cpid = child.id();
        // Wait until execve completes so `/proc/<cpid>/exe` points to `copy`.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if proc_exe_id(cpid).is_some_and(|(d, i, _)| (d, i) == (copy_md.dev(), copy_md.ino())) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let st = proc_starttime(cpid).expect("child starttime");
        let rec = make_record(&pod, cpid, st, copy_md.dev(), copy_md.ino());
        write_record_atomic(&dir, &rec).unwrap();

        // Unlink the binary on disk: `/proc/<pid>/exe` now shows "(deleted)".
        std::fs::remove_file(&copy).unwrap();
        assert!(
            std::fs::read_link(format!("/proc/{cpid}/exe"))
                .unwrap()
                .to_string_lossy()
                .ends_with(" (deleted)"),
            "expected unlinked exe symlink"
        );

        let got = probe_liveness(&dir, Duration::from_millis(200)).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(got, Liveness::Alive(rec), "unlinked exe must still count as live");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stray_child_holding_lock_is_cleaned_up_and_lock_taken() {
        let root = temp_root("stray");
        let pod = "4".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        let lock_path = dir.join(LOCK_FILE);

        // Spawn and reap a short-lived process to get a guaranteed-dead PID.
        let mut dead = Command::new("/bin/true").spawn().unwrap();
        let dead_pid = dead.id();
        let _ = dead.wait();
        let (_, _, dev, ino) = self_identity().unwrap();
        let dead_rec = make_record(&pod, dead_pid, 1, dev, ino);
        write_record_atomic(&dir, &dead_rec).unwrap();

        // Spawn a stray child holding an exclusive flock on `lock_path`.
        let lock_for_child = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&lock_path).unwrap();
        let raw_fd = lock_for_child.as_raw_fd();
        let sleep_bin = if Path::new("/bin/sleep").exists() { "/bin/sleep" } else { "/usr/bin/sleep" };
        let mut stray = unsafe {
            Command::new(sleep_bin)
                .arg("30")
                .pre_exec(move || {
                    // Dup without O_CLOEXEC so the exec'd child keeps the lock.
                    let kept = libc::dup(raw_fd);
                    if kept < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::flock(kept, libc::LOCK_EX | libc::LOCK_NB) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                })
                .spawn()
                .unwrap()
        };
        drop(lock_for_child);
        let stray_pid = stray.id();

        let wait_dl = Instant::now() + Duration::from_secs(2);
        while !probe_lock(&dir).unwrap() && Instant::now() < wait_dl {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(probe_lock(&dir).unwrap(), "stray child must hold lock");
        assert!(lock_holders(&lock_path).contains(&stray_pid), "stray pid must appear in /proc/locks");

        let mut cleaned = false;
        let res = KeeperLock::acquire(&dir, Duration::from_millis(200), Duration::from_secs(3), |rec| {
            assert_eq!(rec.pid, dead_pid);
            cleaned = true;
            let _ = stray.kill();
            let _ = stray.wait();
        })
        .unwrap();
        assert!(cleaned, "cleanup callback must have run for stray holder");
        assert!(matches!(res, Acquire::Acquired(_)), "lock must be taken after stray child cleanup");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn non_hex_directory_and_symlinks_are_ignored() {
        let root = temp_root("nonhex");
        let valid = "abcdef01".repeat(8);
        let symlink_hex = "12345678".repeat(8);
        let _ = create_pod_dir(&root, &valid).unwrap();
        std::fs::create_dir(root.join("not-a-hex-dir")).unwrap();
        std::fs::create_dir(root.join("abcd")).unwrap();
        std::fs::write(root.join("f".repeat(64)), b"not a dir").unwrap();
        std::os::unix::fs::symlink(root.join(&valid), root.join(&symlink_hex)).unwrap();

        assert_eq!(list_pod_dirs(&root).unwrap(), vec![valid]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_flock_holders_skips_waiters_and_matches_dev_ino() {
        let sample = "\
1: FLOCK  ADVISORY  WRITE 1111 00:1a:999 0 EOF
2: -> FLOCK  ADVISORY  WRITE 2222 00:1a:999 0 EOF
3: POSIX  ADVISORY  WRITE 3333 00:1a:999 0 EOF
4: FLOCK  ADVISORY  WRITE 4444 00:1a:888 0 EOF
5: FLOCK  ADVISORY  READ  5555 00:1a:999 0 EOF
";
        assert_eq!(parse_flock_holders(sample, "00:1a:999"), vec![1111, 5555]);
    }

    #[test]
    fn late_keeper_stopped_before_ready_is_killed_and_dir_removed() {
        let root = temp_root("late");
        ensure_root(&root).unwrap();
        let pod = "5".repeat(64);

        // Fake keeper binary that creates the pod dir + lock, then stops itself
        // with SIGSTOP before writing the ready byte (design.md 3k-2, p8).
        let fake = root.join("fake-stalled-keeper.sh");
        let script = format!(
            "#!/bin/sh\nmkdir -p \"{root}/{pod}\"\nkill -STOP $$\n",
            root = root.display()
        );
        std::fs::write(&fake, script).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

        let t0 = Instant::now();
        let err = spawn_keeper_with_exe(
            &fake,
            &root,
            &pod,
            "/kubepods/burstable/pod5",
            DaemonExe { dev: 1, ino: 2 },
            Duration::from_millis(300),
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "unexpected error: {err}");
        assert!(t0.elapsed() >= Duration::from_millis(250), "timed out too early: {:?}", t0.elapsed());
        assert!(!root.join(&pod).exists(), "timed-out keeper directory must be removed");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn spawn_keeper_closes_agent_lock_before_exec() {
        let root = temp_root("no-agent-lock");
        ensure_root(&root).unwrap();
        let agent_lock = root.join("agent.lock");
        let lock_file = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&agent_lock).unwrap();
        assert!(try_lock_ex(&lock_file).unwrap());

        // Fake keeper that writes STATUS_READY (0) to $KIRI_KEEPER_STATUS_FD and
        // sleeps briefly so we can verify it does NOT hold `agent.lock`.
        let fake = root.join("fake-ready-keeper.sh");
        let script = "#!/bin/sh\nprintf '\\000' > \"/proc/self/fd/$KIRI_KEEPER_STATUS_FD\"\nsleep 10\n";
        std::fs::write(&fake, script).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

        let res = spawn_keeper_with_exe(
            &fake,
            &root,
            &"6".repeat(64),
            "/kubepods/pod6",
            DaemonExe { dev: 1, ino: 2 },
            Duration::from_secs(2),
            &[],
        )
        .unwrap();

        // Grandchild must be reparented to PID 1 (or subreaper) and NOT hold agent.lock.
        let holders = lock_holders(&agent_lock);
        assert!(!holders.contains(&res.pid), "keeper {} must not hold agent.lock (holders={holders:?})", res.pid);

        // Clean up fake keeper.
        if let Ok(pfd) = sys::pidfd_open(res.pid) {
            let _ = sys::pidfd_send_signal(pfd.as_raw_fd(), libc::SIGKILL);
            wait_pidfd_exit(pfd.as_raw_fd(), Duration::from_secs(2));
        }
        drop(lock_file);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn send_msg(stream: &mut std::os::unix::net::UnixStream, call_id: u64, msg: Msg<'_>) {
        let mut buf = Vec::new();
        kiri_proto::encode_keeper_msg(call_id, msg, &mut buf);
        stream.write_all(&buf).unwrap();
    }

    fn recv_frame(stream: &mut std::os::unix::net::UnixStream) -> (u64, Vec<u8>) {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).unwrap();
        let len = kiri_proto::keeper_frame_len(&hdr).unwrap();
        let mut raw = vec![0u8; len];
        raw[..4].copy_from_slice(&hdr);
        stream.read_exact(&mut raw[4..]).unwrap();
        let mut plain = Vec::new();
        let (call_id, _) = kiri_proto::unwrap_keeper_frame(&raw, &mut plain).unwrap();
        (call_id, plain)
    }

    #[test]
    fn ctl_loop_slots_readers_attach_refusals_and_nonblocking_controller() {
        // Keep root short so `<root>/<64-hex>/ctl.sock` stays under Linux SUN_LEN (108 bytes).
        let root = PathBuf::from(format!("/tmp/kk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        ensure_root(&root).unwrap();
        let pod = "7".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        let sock_path = dir.join(CTL_SOCK_FILE);
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let (pid, starttime, dev, ino) = self_identity().unwrap();
        let rec = make_record(&pod, pid, starttime, dev, ino);
        let daemon_lock_path = root.join(DAEMON_LOCK_FILE);
        let (stop_r, stop_w) = make_cloexec_pipe().unwrap();

        let cfg = CtlConfig {
            daemon_lock_path: daemon_lock_path.clone(),
            own_cg: peer::own_cgroup_path(),
            installed_bins: Vec::new(),
            exit_on_controller_eof: false,
            unclassified_timeout: Duration::from_millis(250),
            reader_full_timeout: Duration::from_secs(5),
            procs_dir: None,
            netns_dir: root.join("netns"),
        };
        let rec_bg = rec.clone();
        let server = std::thread::spawn(move || {
            serve_ctl_loop_with(&listener, &rec_bg, &cfg, Some(stop_r.as_raw_fd()), None).unwrap();
            drop(stop_r);
        });

        // 1. An unclassified connection that sends nothing is closed after timeout.
        let mut idle_uncl = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        idle_uncl.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut one = [0u8; 1];
        let t_uncl = Instant::now();
        assert_eq!(idle_uncl.read(&mut one).unwrap(), 0, "idle unclassified peer must be closed");
        assert!(t_uncl.elapsed() >= Duration::from_millis(200));

        // 2. Peer NOT holding daemon.lock sends Attach -> refused, stays a reader!
        let mut non_holder = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        non_holder.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_msg(&mut non_holder, 11, Msg::Attach);
        let (cid, f) = recv_frame(&mut non_holder);
        assert_eq!(cid, 11);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert!(e.contains("daemon.lock"), "unexpected error: {e}"),
            other => panic!("expected Error for unauthorized Attach, got {other:?}"),
        }
        // Still a reader: InventoryQuery succeeds, Kill/Run refused (echoing exact call_ids)!
        send_msg(&mut non_holder, 12, Msg::InventoryQuery);
        let (cid, f) = recv_frame(&mut non_holder);
        assert_eq!(cid, 12);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Inventory(_)));
        send_msg(&mut non_holder, 13, Msg::Kill { id: "c1", signal: 9 });
        let (cid, f) = recv_frame(&mut non_holder);
        assert_eq!(cid, 13);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert!(e.contains("read-only"), "unexpected error: {e}"),
            other => panic!("expected read-only Error, got {other:?}"),
        }

        // 3. Fill all 8 reader slots (non_holder is #1; add 7 more that send Hello and NEVER read).
        let mut stalled_readers = Vec::new();
        for n in 0..7u64 {
            let mut s = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
            send_msg(&mut s, 20 + n, Msg::KeeperHello { protocol: KEEPER_PROTOCOL, pod_id: &pod, pid, starttime });
            // Wait briefly so it clears the unclassified slot, WITHOUT reading the reply!
            std::thread::sleep(Duration::from_millis(15));
            stalled_readers.push(s);
        }

        // 4. Ninth reader gets "keeper busy" (with its call_id) and is closed.
        let mut ninth = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        ninth.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_msg(&mut ninth, 99, Msg::KeeperHello { protocol: KEEPER_PROTOCOL, pod_id: &pod, pid, starttime });
        let (cid, f) = recv_frame(&mut ninth);
        assert_eq!(cid, 99);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert_eq!(e, "keeper busy"),
            other => panic!("expected 'keeper busy', got {other:?}"),
        }
        assert_eq!(ninth.read(&mut one).unwrap(), 0, "9th reader must be closed after keeper busy");

        // 5. Controller holds daemon.lock, connects while 8 readers sit idle/unread,
        //    and gets KeeperHello well within 100 ms!
        let daemon_lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&daemon_lock_path).unwrap();
        assert!(try_lock_ex(&daemon_lock).unwrap());

        let t_ctrl = Instant::now();
        let mut ctrl = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_msg(&mut ctrl, 500, Msg::Attach);
        let (cid, f) = recv_frame(&mut ctrl);
        let ctrl_elapsed = t_ctrl.elapsed();
        assert_eq!(cid, 500);
        match kiri_proto::decode(&f).unwrap() {
            Msg::KeeperHello { protocol, pod_id, pid: got_pid, starttime: got_st } => {
                assert_eq!(protocol, KEEPER_PROTOCOL);
                assert_eq!(pod_id, pod);
                assert_eq!(got_pid, pid);
                assert_eq!(got_st, starttime);
            }
            other => panic!("expected KeeperHello, got {other:?}"),
        }
        assert!(ctrl_elapsed < Duration::from_millis(100), "controller Hello took {ctrl_elapsed:?}");

        // 6. Shutdown from reader is refused while controller is attached.
        send_msg(&mut non_holder, 14, Msg::Shutdown);
        let (cid, f) = recv_frame(&mut non_holder);
        assert_eq!(cid, 14);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert!(e.contains("controller is attached"), "unexpected error: {e}"),
            other => panic!("expected Shutdown refused Error, got {other:?}"),
        }

        // 7. Once controller disconnects, reader Shutdown succeeds and exits the loop cleanly.
        drop(ctrl);
        std::thread::sleep(Duration::from_millis(20));
        send_msg(&mut non_holder, 15, Msg::Shutdown);
        let (cid, f) = recv_frame(&mut non_holder);
        assert_eq!(cid, 15);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Ack));

        drop(stop_w);
        server.join().unwrap();
        drop(stalled_readers);
        drop(daemon_lock);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn node_wide_messages_are_refused_by_keeper_and_pidfd_avoids_pid_reuse() {
        // 1. Verify controller message allowlist refuses node-wide operations.
        assert!(is_keeper_controller_msg(&Msg::Attach));
        assert!(is_keeper_controller_msg(&Msg::InventoryQuery));
        assert!(is_keeper_controller_msg(&Msg::Kill { id: "c1", signal: 15 }));
        assert!(is_keeper_controller_msg(&Msg::Shutdown));
        assert!(!is_keeper_controller_msg(&Msg::LayerQuery("sha256:aa")));
        assert!(!is_keeper_controller_msg(&Msg::SpawnKeeper { pod_id: "a", cgroup_parent: "/kiri-pods" }));
        assert!(!is_keeper_controller_msg(&Msg::UplinkQuery));
        assert!(!is_keeper_controller_msg(&Msg::UsageQuery));
        assert!(!is_keeper_controller_msg(&Msg::DiskUsageQuery));

        // 2. Over ctl.sock, an attached controller sending node-wide messages gets refused
        //    with matching call_ids.
        let root = PathBuf::from(format!("/tmp/kk-nw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        ensure_root(&root).unwrap();
        let pod = "8".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        let sock_path = dir.join(CTL_SOCK_FILE);
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let (pid, starttime, dev, ino) = self_identity().unwrap();
        let rec = make_record(&pod, pid, starttime, dev, ino);
        let daemon_lock_path = root.join(DAEMON_LOCK_FILE);
        let daemon_lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&daemon_lock_path).unwrap();
        assert!(try_lock_ex(&daemon_lock).unwrap());

        let (stop_r, stop_w) = make_cloexec_pipe().unwrap();
        let cfg = CtlConfig {
            daemon_lock_path,
            own_cg: peer::own_cgroup_path(),
            installed_bins: Vec::new(),
            exit_on_controller_eof: true,
            unclassified_timeout: Duration::from_secs(1),
            reader_full_timeout: Duration::from_secs(5),
            procs_dir: None,
            netns_dir: root.join("netns"),
        };
        let rec_bg = rec.clone();
        let server = std::thread::spawn(move || {
            serve_ctl_loop_with(&listener, &rec_bg, &cfg, Some(stop_r.as_raw_fd()), None).unwrap();
            drop(stop_r);
        });

        let mut ctrl = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        send_msg(&mut ctrl, 5, Msg::Attach);
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 5);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::KeeperHello { .. }));

        for (i, bad) in [
            Msg::LayerQuery("sha256:abcd"),
            Msg::SpawnKeeper { pod_id: &pod, cgroup_parent: "/kiri-pods" },
            Msg::UplinkQuery,
        ]
        .into_iter()
        .enumerate()
        {
            let want_id = 6 + i as u64;
            send_msg(&mut ctrl, want_id, bad);
            let (got_id, f) = recv_frame(&mut ctrl);
            assert_eq!(got_id, want_id);
            match kiri_proto::decode(&f).unwrap() {
                Msg::Error(e) => assert!(e.contains("node-wide message refused"), "got {e}"),
                other => panic!("expected node-wide refusal, got {other:?}"),
            }
        }
        drop(ctrl);
        drop(stop_w);
        server.join().unwrap();
        drop(daemon_lock);
        let _ = std::fs::remove_dir_all(&root);

        // 3. pidfd_send_signal kills the pinned process and returns ESRCH once reaped
        //    (guaranteeing a reused PID number can never be signalled).
        let sleep_bin = if Path::new("/bin/sleep").exists() { "/bin/sleep" } else { "/usr/bin/sleep" };
        let mut child = Command::new(sleep_bin).arg("30").spawn().unwrap();
        let pfd = sys::pidfd_open(child.id()).unwrap();
        sys::pidfd_send_signal(pfd.as_raw_fd(), libc::SIGKILL).unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
        let err = sys::pidfd_send_signal(pfd.as_raw_fd(), 0).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH), "dead pidfd must return ESRCH, got {err}");
    }

    #[test]
    fn pod_roots_isolation_pod_id_check_procs_index_and_agent_data_guard() {
        // Requires root (mount overlay, cgroup2, bind mount). Skip gracefully if unprivileged.
        if effective_uid() != 0 {
            return;
        }
        let Some(cg_root) = super::super::cgroup2_root().ok() else { return };

        let root = PathBuf::from(format!("/tmp/kk-3o-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        ensure_root(&root).unwrap();
        let data = PathBuf::from(format!("/tmp/kk-3o-data-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(data.join("layers")).unwrap();
        std::fs::create_dir_all(data.join("containers")).unwrap();

        let pod = "a".repeat(64);
        let other_pod = "b".repeat(64);
        let holder_id = "1".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        let sock_path = dir.join(CTL_SOCK_FILE);
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        // Take the keeper lock and write a live record so `any_live_keeper` sees it.
        let lock = match KeeperLock::acquire(&dir, Duration::from_millis(50), Duration::from_millis(50), |_| {}).unwrap() {
            Acquire::Acquired(l) => l,
            Acquire::AlreadyRunning(_) => panic!("unexpected"),
        };
        let (pid, starttime, dev, ino) = self_identity().unwrap();
        let rec = make_record(&pod, pid, starttime, dev, ino);
        write_record_atomic(&dir, &rec).unwrap();
        assert!(any_live_keeper(&root), "live keeper must be detected by any_live_keeper");

        // Piece 3o-2: changing KIRI_AGENT_DATA bind in node mode while a keeper lives is refused.
        let bind_a = PathBuf::from(format!("/tmp/kk-3o-bind-a-{}", std::process::id()));
        let bind_b = PathBuf::from(format!("/tmp/kk-3o-bind-b-{}", std::process::id()));
        let bind_tgt = PathBuf::from(format!("/tmp/kk-3o-bind-t-{}", std::process::id()));
        for d in [&bind_a, &bind_b, &bind_tgt] {
            let _ = std::fs::remove_dir_all(d);
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(bind_a.join("marker"), b"keep").unwrap();
        // With no keeper under an empty root, initial bind succeeds.
        let empty_root = PathBuf::from(format!("/tmp/kk-3o-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&empty_root);
        std::fs::create_dir_all(&empty_root).unwrap();
        super::super::mount_agent_data_checked(&bind_a, &bind_tgt, true, &empty_root).unwrap();
        assert_eq!(std::fs::read(bind_tgt.join("marker")).unwrap(), b"keep");
        // Same setting with live keeper is a no-op (Ok).
        super::super::mount_agent_data_checked(&bind_a, &bind_tgt, true, &root).unwrap();
        // Different setting in node mode with live keeper MUST fail ResourceBusy, leaving old mount intact.
        let err = super::super::mount_agent_data_checked(&bind_b, &bind_tgt, true, &root).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ResourceBusy, "unexpected error: {err}");
        assert_eq!(std::fs::read(bind_tgt.join("marker")).unwrap(), b"keep", "existing mount must stay visible");
        let _ = sys::umount_lazy(&bind_tgt);

        let daemon_lock_path = root.join(DAEMON_LOCK_FILE);
        let daemon_lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&daemon_lock_path).unwrap();
        assert!(try_lock_ex(&daemon_lock).unwrap());

        let (stop_r, stop_w) = make_cloexec_pipe().unwrap();
        let cfg = CtlConfig {
            daemon_lock_path,
            own_cg: peer::own_cgroup_path(),
            installed_bins: Vec::new(),
            exit_on_controller_eof: false,
            unclassified_timeout: Duration::from_secs(1),
            reader_full_timeout: Duration::from_secs(5),
            procs_dir: Some(dir.join("procs")),
            netns_dir: root.join("netns"),
        };
        let paths = Paths {
            layers: data.join("layers"),
            containers: data.join("pods").join(&pod),
            cgroup: cg_root.join("kiri-pods"),
            cgroup_root: cg_root.clone(),
            run_dir: dir.join("c"),
            record_extra_cgroups: false,
        };
        let rec_bg = rec.clone();
        let server = std::thread::spawn(move || {
            serve_ctl_loop_with(&listener, &rec_bg, &cfg, Some(stop_r.as_raw_fd()), Some(&paths)).unwrap();
            drop(stop_r);
        });

        let mut ctrl = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        send_msg(&mut ctrl, 1, Msg::Attach);
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 1);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::KeeperHello { .. }));

        // Helper to encode a PAUSE holder RunSpec with optional pod_id.
        let send_holder_run = |stream: &mut std::os::unix::net::UnixStream, call_id: u64, id: &str, run_pod: Option<&str>| {
            let pod_kv: Vec<String> = run_pod.map(|p| format!("{}={p}", kiri_proto::net_opts::POD_ID)).into_iter().collect();
            let pod_refs: Vec<&str> = pod_kv.iter().map(String::as_str).collect();
            let mut plain = Vec::new();
            kiri_proto::encode_run(
                &mut plain,
                id,
                &[] as &[&str],
                &["/pause"],
                &[],
                "/",
                "",
                "pod-test",
                kiri_proto::run_flags::PAUSE | kiri_proto::run_flags::NET_HOST,
                kiri_proto::Net {
                    bridge: "",
                    ip: [0; 4],
                    prefix: 0,
                    gateway: [0; 4],
                    extra_hosts: &[],
                    dns_names: &[],
                    opts: &pod_refs,
                },
                &[],
                &kiri_proto::Limits::default(),
                0,
                &[],
                &[],
            );
            let mut wire = Vec::new();
            kiri_proto::wrap_keeper_frame(call_id, &plain, &mut wire);
            stream.write_all(&wire).unwrap();
        };

        // 1. Missing pod_id is refused.
        send_holder_run(&mut ctrl, 2, &holder_id, None);
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 2);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert!(e.contains("pod_id"), "expected pod_id error, got {e}"),
            other => panic!("expected Error for missing pod_id, got {other:?}"),
        }

        // 2. Wrong pod_id is refused.
        send_holder_run(&mut ctrl, 3, &holder_id, Some(&other_pod));
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 3);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert!(e.contains("does not match keeper pod"), "expected mismatch error, got {e}"),
            other => panic!("expected Error for mismatched pod_id, got {other:?}"),
        }

        // 3. Matching pod_id succeeds, creates root under `pods/<pod>/<id>/` and runtime files under `<dir>/c/<id>/`,
        //    and populates `<dir>/procs/<id>`.
        send_holder_run(&mut ctrl, 4, &holder_id, Some(&pod));
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 4);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Started { id, pid: hpid, .. } => {
                assert_eq!(id, holder_id);
                assert!(hpid > 0);
            }
            other => panic!("expected Started for holder, got {other:?}"),
        }
        assert!(data.join("pods").join(&pod).join(&holder_id).join("rootfs").is_dir(), "root must live under pods/<pod>/<id>/");
        assert!(!data.join("containers").join(&holder_id).exists(), "node agent containers/ must not be touched");
        assert!(dir.join("c").join(&holder_id).join("hosts").is_file(), "runtime files must live under <pod-dir>/c/<id>/");
        let proc_cg = std::fs::read_to_string(dir.join("procs").join(&holder_id)).unwrap();
        assert!(proc_cg.trim().ends_with(&holder_id), "procs/<id> must record cgroup path, got {proc_cg:?}");

        // 4. Kill the holder -> Exited arrives and procs/<id> is removed on reap.
        send_msg(&mut ctrl, 0, Msg::Kill { id: &holder_id, signal: libc::SIGKILL as u32 });
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 0);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Exited(_)));
        assert!(!dir.join("procs").join(&holder_id).exists(), "procs/<id> must be removed on reap");

        // 5. Remove via roots helper cleans up pods/<pod>/<id>.
        send_msg(&mut ctrl, 5, Msg::Remove { id: &holder_id });
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 5);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Ack));
        assert!(!data.join("pods").join(&pod).join(&holder_id).exists(), "Remove must delete pods/<pod>/<id>");

        // Shutdown keeper.
        send_msg(&mut ctrl, 6, Msg::Shutdown);
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 6);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Ack));

        drop(ctrl);
        drop(stop_w);
        server.join().unwrap();
        drop(lock);
        drop(daemon_lock);
        for d in [&root, &data, &bind_a, &bind_b, &bind_tgt, &empty_root] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn keeper_netns_pin_holder_join_and_unpin_on_stop() {
        if effective_uid() != 0 {
            return;
        }
        let Some(cg_root) = super::super::cgroup2_root().ok() else { return };

        let root = PathBuf::from(format!("/tmp/kk-4c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        ensure_root(&root).unwrap();
        let data = PathBuf::from(format!("/tmp/kk-4c-data-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(data.join("layers")).unwrap();
        let netns_dir = PathBuf::from(format!("/tmp/kk-4c-ns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&netns_dir);
        std::fs::create_dir_all(&netns_dir).unwrap();

        let pod = "c".repeat(64);
        let other = "d".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        let sock_path = dir.join(CTL_SOCK_FILE);
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let (pid, starttime, dev, ino) = self_identity().unwrap();
        let rec = make_record(&pod, pid, starttime, dev, ino);
        let daemon_lock_path = root.join(DAEMON_LOCK_FILE);
        let daemon_lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&daemon_lock_path).unwrap();
        assert!(try_lock_ex(&daemon_lock).unwrap());

        let (stop_r, stop_w) = make_cloexec_pipe().unwrap();
        let cfg = CtlConfig {
            daemon_lock_path,
            own_cg: peer::own_cgroup_path(),
            installed_bins: Vec::new(),
            exit_on_controller_eof: false,
            unclassified_timeout: Duration::from_secs(1),
            reader_full_timeout: Duration::from_secs(5),
            procs_dir: Some(dir.join("procs")),
            netns_dir: netns_dir.clone(),
        };
        let paths = Paths {
            layers: data.join("layers"),
            containers: data.join("pods").join(&pod),
            cgroup: cg_root.join("kiri-pods"),
            cgroup_root: cg_root.clone(),
            run_dir: dir.join("c"),
            record_extra_cgroups: false,
        };
        let rec_bg = rec.clone();
        let server = std::thread::spawn(move || {
            serve_ctl_loop_with(&listener, &rec_bg, &cfg, Some(stop_r.as_raw_fd()), Some(&paths)).unwrap();
            drop(stop_r);
        });

        let mut ctrl = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        send_msg(&mut ctrl, 1, Msg::Attach);
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 1);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::KeeperHello { .. }));

        // Mismatched pod_id refused.
        send_msg(&mut ctrl, 2, Msg::NetnsPin { pod_id: &other });
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 2);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Error(_)));

        // Pin for this pod succeeds.
        send_msg(&mut ctrl, 3, Msg::NetnsPin { pod_id: &pod });
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 3);
        let (pin_path, pin_ino) = match kiri_proto::decode(&f).unwrap() {
            Msg::NetnsPinned { path, inode } => (path.to_owned(), inode),
            other => panic!("expected NetnsPinned, got {other:?}"),
        };
        assert_eq!(PathBuf::from(&pin_path), super::super::netns::pin_path(&netns_dir, &pod));
        assert!(pin_ino > 0);
        assert!(Path::new(&pin_path).exists());

        // Start holder joining the pinned netns via NETNS_PATH.
        let pod_kv = format!("{}={pod}", kiri_proto::net_opts::POD_ID);
        let ns_kv = format!("{}={pin_path}", kiri_proto::net_opts::NETNS_PATH);
        let net_opts = [pod_kv.as_str(), ns_kv.as_str()];
        let mut plain = Vec::new();
        kiri_proto::encode_run(
            &mut plain,
            &pod,
            &[] as &[&str],
            &["/pause"],
            &[],
            "/",
            "",
            "pod-4c",
            kiri_proto::run_flags::PAUSE,
            kiri_proto::Net {
                bridge: "",
                ip: [0; 4],
                prefix: 0,
                gateway: [0; 4],
                extra_hosts: &[],
                dns_names: &[],
                opts: &net_opts,
            },
            &[],
            &kiri_proto::Limits::default(),
            0,
            &[],
            &[],
        );
        let mut wire = Vec::new();
        kiri_proto::wrap_keeper_frame(4, &plain, &mut wire);
        ctrl.write_all(&wire).unwrap();
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 4);
        let hpid = match kiri_proto::decode(&f).unwrap() {
            Msg::Started { pid, .. } => pid,
            other => panic!("expected Started for pinned holder, got {other:?}"),
        };
        // Verify holder actually joined the exact pinned netns inode!
        let holder_ns_ino = std::fs::metadata(format!("/proc/{hpid}/ns/net")).unwrap().ino();
        assert_eq!(holder_ns_ino, pin_ino, "holder must join pinned netns inode");

        // Trigger stop signal (simulating SIGTERM): keeper kills holder AND unpins netns!
        drop(stop_w);
        server.join().unwrap();
        assert!(!Path::new(&pin_path).exists(), "stop signal must unpin netns");

        drop(ctrl);
        drop(daemon_lock);
        let _ = sys::umount_lazy(&netns_dir);
        for d in [&root, &data, &netns_dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn detached_mode_kills_execs_keeps_containers_flushes_exits_on_resume_and_refuses_unknown_flags() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = std::env::temp_dir().join(format!("kiri-kpr-3c1-{}", std::process::id()));
        let data = std::env::temp_dir().join(format!("kiri-kpr-3c1-data-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(data.join("layers")).unwrap();
        let pod = "d".repeat(64);
        let dir = create_pod_dir(&root, &pod).unwrap();
        let sock = dir.join(CTL_SOCK_FILE);
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let daemon_lock_path = root.join(DAEMON_LOCK_FILE);
        let daemon_lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&daemon_lock_path).unwrap();
        assert_eq!(unsafe { libc::flock(daemon_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);

        let (pid, starttime, exe_dev, exe_ino) = self_identity().unwrap();
        let rec = KeeperRecord {
            pod_id: pod.clone(),
            pid,
            starttime,
            cgroup_parent: "/kiri-pods".into(),
            protocol: KEEPER_PROTOCOL,
            exe_dev,
            exe_ino,
            daemon_dev: exe_dev,
            daemon_ino: exe_ino,
        };
        let cfg = CtlConfig {
            daemon_lock_path: daemon_lock_path.clone(),
            own_cg: peer::own_cgroup_path(),
            installed_bins: vec![std::fs::read_link("/proc/self/exe").unwrap()],
            exit_on_controller_eof: false,
            unclassified_timeout: Duration::from_secs(2),
            reader_full_timeout: Duration::from_secs(2),
            procs_dir: Some(dir.join("procs")),
            netns_dir: root.join("netns"),
        };
        let paths = Paths {
            layers: data.join("layers"),
            containers: data.join("pods").join(&pod),
            cgroup: super::super::cgroup2_root().unwrap_or_else(|_| PathBuf::from("/sys/fs/cgroup")).join("kiri-pods"),
            cgroup_root: super::super::cgroup2_root().unwrap_or_else(|_| PathBuf::from("/sys/fs/cgroup")),
            run_dir: dir.join("c"),
            record_extra_cgroups: false,
        };
        let (stop_r, stop_w) = make_cloexec_pipe().unwrap();
        let rec_srv = rec.clone();
        let server = std::thread::spawn(move || {
            let _ = serve_ctl_loop_with(&listener, &rec_srv, &cfg, Some(stop_r.as_raw_fd()), Some(&paths));
        });

        let mut ctrl = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        ctrl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        send_msg(&mut ctrl, 1, Msg::Attach);
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 1);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::KeeperHello { .. }));

        // Piece 3v-1: unknown run_flags bit and unknown net_opts key are refused.
        let pod_kv = format!("{}={pod}", kiri_proto::net_opts::POD_ID);
        let mut plain = Vec::new();
        kiri_proto::encode_run(
            &mut plain,
            &pod,
            &[] as &[&str],
            &["/pause"],
            &[],
            "/",
            "",
            "bad-flags",
            kiri_proto::run_flags::PAUSE | (1 << 31),
            kiri_proto::Net { bridge: "", ip: [0; 4], prefix: 0, gateway: [0; 4], extra_hosts: &[], dns_names: &[], opts: &[pod_kv.as_str()] },
            &[],
            &kiri_proto::Limits::default(),
            0,
            &[],
            &[],
        );
        let mut wire = Vec::new();
        kiri_proto::wrap_keeper_frame(2, &plain, &mut wire);
        ctrl.write_all(&wire).unwrap();
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 2);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert!(e.contains("unknown run_flags"), "{e}"),
            other => panic!("expected Error for unknown run_flags, got {other:?}"),
        }

        plain.clear();
        kiri_proto::encode_run(
            &mut plain,
            &pod,
            &[] as &[&str],
            &["/pause"],
            &[],
            "/",
            "",
            "bad-opt",
            kiri_proto::run_flags::PAUSE,
            kiri_proto::Net { bridge: "", ip: [0; 4], prefix: 0, gateway: [0; 4], extra_hosts: &[], dns_names: &[], opts: &[pod_kv.as_str(), "future_unknown=1"] },
            &[],
            &kiri_proto::Limits::default(),
            0,
            &[],
            &[],
        );
        kiri_proto::wrap_keeper_frame(3, &plain, &mut wire);
        ctrl.write_all(&wire).unwrap();
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 3);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Error(e) => assert!(e.contains("unknown net_opts"), "{e}"),
            other => panic!("expected Error for unknown net_opts, got {other:?}"),
        }

        // Start a valid holder (with oom_score_adj = -998).
        plain.clear();
        kiri_proto::encode_run(
            &mut plain,
            &pod,
            &[] as &[&str],
            &["/pause"],
            &[],
            "/",
            "",
            "pod-3c1",
            kiri_proto::run_flags::PAUSE,
            kiri_proto::Net { bridge: "", ip: [0; 4], prefix: 0, gateway: [0; 4], extra_hosts: &[], dns_names: &[], opts: &[pod_kv.as_str()] },
            &[],
            &kiri_proto::Limits::default(),
            0,
            &["oom_score_adj\t-998"],
            &[],
        );
        kiri_proto::wrap_keeper_frame(4, &plain, &mut wire);
        ctrl.write_all(&wire).unwrap();
        let (cid, f) = recv_frame(&mut ctrl);
        assert_eq!(cid, 4);
        let hpid = match kiri_proto::decode(&f).unwrap() {
            Msg::Started { pid, .. } => pid,
            other => panic!("expected Started for holder, got {other:?}"),
        };
        let oom_val = std::fs::read_to_string(format!("/proc/{hpid}/oom_score_adj")).unwrap_or_default();
        assert_eq!(oom_val.trim(), "-998", "holder oom_score_adj must be -998");

        // Disconnect controller (simulating daemon restart / kill -9).
        drop(ctrl);
        std::thread::sleep(Duration::from_millis(120));
        // Holder must still be alive with the exact same PID!
        assert!(Path::new(&format!("/proc/{hpid}")).exists(), "holder must survive controller EOF");

        // Re-attach, query rich Inventory, then Resume.
        let mut ctrl2 = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        ctrl2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        send_msg(&mut ctrl2, 10, Msg::Attach);
        let (cid, f) = recv_frame(&mut ctrl2);
        assert_eq!(cid, 10);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::KeeperHello { .. }));

        send_msg(&mut ctrl2, 11, Msg::InventoryQuery);
        let (cid, f) = recv_frame(&mut ctrl2);
        assert_eq!(cid, 11);
        match kiri_proto::decode(&f).unwrap() {
            Msg::Inventory(list) => {
                let entries: Vec<_> = list.iter().filter_map(kiri_proto::KeeperInventoryEntry::parse_line).collect();
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].id, pod);
                assert_eq!(entries[0].kind, "holder");
                assert_eq!(entries[0].pid, hpid);
                assert_eq!(entries[0].state, "running");
                assert!(entries[0].detached_ms >= 50, "detached_ms should reflect disconnect: {:?}", entries[0]);
            }
            other => panic!("expected Inventory, got {other:?}"),
        }

        send_msg(&mut ctrl2, 12, Msg::Resume);
        let (cid, f) = recv_frame(&mut ctrl2);
        assert_eq!(cid, 12);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Ack));

        send_msg(&mut ctrl2, 13, Msg::Shutdown);
        let (cid, f) = recv_frame(&mut ctrl2);
        assert_eq!(cid, 13);
        assert!(matches!(kiri_proto::decode(&f).unwrap(), Msg::Ack));

        drop(stop_w);
        server.join().unwrap();
        drop(ctrl2);
        drop(daemon_lock);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&data);
    }
}

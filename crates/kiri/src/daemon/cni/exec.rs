//! CNI plugin runner on a checked file descriptor (Piece 4b-1, design N8).
//!
//! Spawns plugins via `std::process::Command` on `/proc/self/fd/<fd>` with an
//! async-signal-safe `pre_exec` hook (`fcntl(fd, F_SETFD, 0)` + `umask(022)`),
//! a clean CNI-only environment, capped stdout (1 MiB) / stderr (64 KiB),
//! per-verb timeouts with process-group `SIGKILL`, and a concurrency cap of 8.

use std::fmt;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const MAX_STDOUT: usize = 1 << 20;
pub const MAX_STDERR: usize = 64 << 10;
pub const MAX_CONCURRENT: usize = 8;
pub const FIXED_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command { Add, Del, Check, Status, Gc, Version }

impl Command {
    pub fn as_str(self) -> &'static str {
        match self {
            Command::Add => "ADD", Command::Del => "DEL", Command::Check => "CHECK",
            Command::Status => "STATUS", Command::Gc => "GC", Command::Version => "VERSION",
        }
    }

    pub fn timeout(self) -> Duration {
        match self {
            Command::Add => Duration::from_secs(100),
            Command::Del | Command::Check | Command::Gc => Duration::from_secs(60),
            Command::Status | Command::Version => Duration::from_secs(5),
        }
    }
}

/// Pod metadata encoded into `CNI_ARGS` (`toCNILabels` keys).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodArgs {
    pub namespace: String,
    pub name: String,
    pub container_id: String,
    pub uid: String,
}

impl PodArgs {
    /// Encodes pod metadata into `CNI_ARGS`, rejecting `;`, `=`, or control
    /// characters in any value (design.md Q4).
    pub fn to_cni_args_checked(&self) -> Result<String, String> {
        let mut parts = vec!["IgnoreUnknown=1".to_string()];
        for (k, v) in [
            ("K8S_POD_NAMESPACE", &self.namespace),
            ("K8S_POD_NAME", &self.name),
            ("K8S_POD_INFRA_CONTAINER_ID", &self.container_id),
            ("K8S_POD_UID", &self.uid),
        ] {
            if v.contains([';', '=', '\0', '\r', '\n']) {
                return Err(format!("invalid {k} for CNI_ARGS: contains forbidden character"));
            }
            if !v.is_empty() {
                parts.push(format!("{k}={v}"));
            }
        }
        Ok(parts.join(";"))
    }

    pub fn to_cni_args(&self) -> String {
        let mut parts = vec!["IgnoreUnknown=1".to_string()];
        for (k, v) in [
            ("K8S_POD_NAMESPACE", &self.namespace),
            ("K8S_POD_NAME", &self.name),
            ("K8S_POD_INFRA_CONTAINER_ID", &self.container_id),
            ("K8S_POD_UID", &self.uid),
        ] {
            if !v.is_empty() { parts.push(format!("{k}={v}")); }
        }
        parts.join(";")
    }
}

/// Parameters for one CNI plugin invocation.
pub struct Invocation<'a> {
    pub plugin_type: &'a str,
    pub file: &'a File,
    pub command: Command,
    pub container_id: &'a str,
    pub netns: &'a str,
    pub ifname: &'a str,
    pub cni_args: &'a str,
    pub bin_dirs: &'a [PathBuf],
    pub stdin: &'a [u8],
    pub timeout_override: Option<Duration>,
    pub on_spawn: Option<&'a dyn Fn(u32)>,
    pub cancel: Option<&'a AtomicBool>,
}

impl<'a> Invocation<'a> {
    pub fn env_pairs(&self) -> Vec<(&'static str, String)> {
        let cni_path = self.bin_dirs.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(":");
        let mut env = vec![
            ("CNI_COMMAND", self.command.as_str().to_string()),
            ("CNI_CONTAINERID", self.container_id.to_string()),
            ("CNI_NETNS", self.netns.to_string()),
            ("CNI_IFNAME", self.ifname.to_string()),
        ];
        if !self.cni_args.is_empty() { env.push(("CNI_ARGS", self.cni_args.to_string())); }
        env.push(("CNI_PATH", cni_path));
        env.push(("PATH", FIXED_PATH.to_string()));
        env
    }

    pub fn effective_timeout(&self) -> Duration {
        self.timeout_override.unwrap_or_else(|| self.command.timeout())
    }
}

#[derive(Debug, Clone)]
pub struct Output {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug)]
pub enum ExecError {
    Io(io::Error),
    TimedOut(Duration),
    Cancelled,
    InvalidArg(String),
    #[cfg(not(target_os = "linux"))]
    Unsupported,
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::Io(e) => write!(f, "CNI exec I/O error: {e}"),
            ExecError::TimedOut(d) => write!(f, "CNI plugin timed out after {} ms", d.as_millis()),
            ExecError::Cancelled => write!(f, "CNI plugin invocation cancelled"),
            ExecError::InvalidArg(m) => write!(f, "invalid CNI exec argument: {m}"),
            #[cfg(not(target_os = "linux"))]
            ExecError::Unsupported => write!(f, "CNI plugin execution is Linux-only"),
        }
    }
}

impl std::error::Error for ExecError {}
impl From<io::Error> for ExecError {
    fn from(e: io::Error) -> Self { Self::Io(e) }
}

/// Bounded concurrency semaphore (`MAX_CONCURRENT` simultaneous plugin runs).
#[derive(Clone, Debug)]
pub struct Runner {
    sem: Arc<Semaphore>,
}

impl Default for Runner {
    fn default() -> Self { Self::new(MAX_CONCURRENT) }
}

impl Runner {
    pub fn new(max_concurrent: usize) -> Self {
        Self { sem: Arc::new(Semaphore::new(max_concurrent.max(1))) }
    }

    pub fn run(&self, inv: &Invocation<'_>) -> Result<Output, ExecError> {
        if inv.plugin_type.is_empty() || inv.plugin_type.contains('\0') {
            return Err(ExecError::InvalidArg("plugin_type must be non-empty".into()));
        }
        if inv.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ExecError::Cancelled);
        }
        let _permit = self.sem.acquire();
        if inv.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ExecError::Cancelled);
        }
        run_impl(inv)
    }
}

#[derive(Debug)]
struct Semaphore {
    state: Mutex<usize>,
    cv: Condvar,
}

impl Semaphore {
    fn new(permits: usize) -> Self { Self { state: Mutex::new(permits), cv: Condvar::new() } }
    fn acquire(self: &Arc<Self>) -> Permit {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *avail == 0 {
            avail = self.cv.wait(avail).unwrap_or_else(|e| e.into_inner());
        }
        *avail -= 1;
        Permit { sem: Arc::clone(self) }
    }
}

struct Permit { sem: Arc<Semaphore> }
impl Drop for Permit {
    fn drop(&mut self) {
        let mut avail = self.sem.state.lock().unwrap_or_else(|e| e.into_inner());
        *avail += 1;
        self.sem.cv.notify_one();
    }
}

#[cfg(not(target_os = "linux"))]
fn run_impl(_inv: &Invocation<'_>) -> Result<Output, ExecError> {
    let _ = (MAX_STDOUT, MAX_STDERR);
    Err(ExecError::Unsupported)
}

#[cfg(target_os = "linux")]
fn run_impl(inv: &Invocation<'_>) -> Result<Output, ExecError> {
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;
    use std::time::Instant;

    let fd: RawFd = inv.file.as_raw_fd();
    let mut cmd = std::process::Command::new(format!("/proc/self/fd/{fd}"));
    cmd.arg0(inv.plugin_type)
        .env_clear()
        .envs(inv.env_pairs())
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Async-signal-safe pre_exec: only fcntl(F_SETFD, 0) + umask(022), zero allocations.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o022);
            Ok(())
        });
    }

    let mut guard = ProcessGroupGuard::new(cmd.spawn()?);
    let pgid = guard.pgid();
    if let Some(cb) = inv.on_spawn {
        cb(pgid);
    }

    let timeout = inv.effective_timeout();
    let deadline = Instant::now() + timeout;
    let mut stdin = guard.child_mut().stdin.take();
    let mut stdout = guard.child_mut().stdout.take();
    let mut stderr = guard.child_mut().stderr.take();
    if inv.stdin.is_empty() {
        stdin = None;
    }
    if let Some(ref f) = stdin { set_nonblock(f.as_raw_fd())?; }
    if let Some(ref f) = stdout { set_nonblock(f.as_raw_fd())?; }
    if let Some(ref f) = stderr { set_nonblock(f.as_raw_fd())?; }

    let mut stdin_off = 0usize;
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out_trunc = false;
    let mut err_trunc = false;
    let mut scratch = [0u8; 4096];

    while stdin.is_some() || stdout.is_some() || stderr.is_some() {
        if inv.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            drop((stdin, stdout, stderr));
            guard.kill_and_reap();
            return Err(ExecError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            drop((stdin, stdout, stderr));
            guard.kill_and_reap();
            return Err(ExecError::TimedOut(timeout));
        }
        let mut wait_ms = deadline.duration_since(now).as_millis().min(i32::MAX as u128) as i32;
        if inv.cancel.is_some() {
            wait_ms = wait_ms.min(25);
        }
        let mut fds = [libc::pollfd { fd: -1, events: 0, revents: 0 }; 3];
        let mut n = 0;
        let (mut idx_in, mut idx_out, mut idx_err) = (None, None, None);
        if let Some(ref f) = stdin {
            idx_in = Some(n);
            fds[n] = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            n += 1;
        }
        if let Some(ref f) = stdout {
            idx_out = Some(n);
            fds[n] = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            n += 1;
        }
        if let Some(ref f) = stderr {
            idx_err = Some(n);
            fds[n] = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            n += 1;
        }

        let rc = unsafe { libc::poll(fds.as_mut_ptr(), n as libc::nfds_t, wait_ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted { continue; }
            drop((stdin, stdout, stderr));
            guard.kill_and_reap();
            return Err(ExecError::Io(e));
        }
        if rc == 0 {
            continue;
        }

        if let Some(i) = idx_in {
            if fds[i].revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0 {
                if let Some(ref f) = stdin {
                    let w = unsafe {
                        libc::write(
                            f.as_raw_fd(),
                            inv.stdin[stdin_off..].as_ptr() as *const libc::c_void,
                            inv.stdin.len() - stdin_off,
                        )
                    };
                    if w > 0 {
                        stdin_off += w as usize;
                        if stdin_off >= inv.stdin.len() { stdin = None; }
                    } else if w == 0 {
                        stdin = None;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                            stdin = None;
                        }
                    }
                }
            }
        }
        if let Some(i) = idx_out {
            if fds[i].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                if drain_fd(stdout.as_ref().unwrap().as_raw_fd(), &mut out_buf, MAX_STDOUT, &mut out_trunc, &mut scratch) {
                    stdout = None;
                }
            }
        }
        if let Some(i) = idx_err {
            if fds[i].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                if drain_fd(stderr.as_ref().unwrap().as_raw_fd(), &mut err_buf, MAX_STDERR, &mut err_trunc, &mut scratch) {
                    stderr = None;
                }
            }
        }
    }

    let status = loop {
        if let Some(st) = guard.child_mut().try_wait()? {
            guard.disarm();
            break st;
        }
        if inv.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            guard.kill_and_reap();
            return Err(ExecError::Cancelled);
        }
        if Instant::now() >= deadline {
            guard.kill_and_reap();
            return Err(ExecError::TimedOut(timeout));
        }
        std::thread::sleep(Duration::from_millis(5));
    };

    Ok(Output {
        exit_code: status.code().or_else(|| status.signal().map(|s| 128 + s)),
        stdout: out_buf,
        stderr: err_buf,
        stdout_truncated: out_trunc,
        stderr_truncated: err_trunc,
    })
}

#[cfg(target_os = "linux")]
fn set_nonblock(fd: std::os::unix::io::RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 { return Err(io::Error::last_os_error()); }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drain_fd(
    fd: std::os::unix::io::RawFd,
    dst: &mut Vec<u8>,
    cap: usize,
    trunc: &mut bool,
    scratch: &mut [u8],
) -> bool {
    loop {
        let r = unsafe { libc::read(fd, scratch.as_mut_ptr() as *mut libc::c_void, scratch.len()) };
        if r > 0 {
            let chunk = &scratch[..r as usize];
            let room = cap.saturating_sub(dst.len());
            if room > 0 { dst.extend_from_slice(&chunk[..chunk.len().min(room)]); }
            if chunk.len() > room { *trunc = true; }
        } else if r == 0 {
            return true;
        } else {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock { return false; }
            if e.kind() == io::ErrorKind::Interrupted { continue; }
            return true;
        }
    }
}

#[cfg(target_os = "linux")]
struct ProcessGroupGuard {
    child: Option<std::process::Child>,
    pgid: u32,
}

#[cfg(target_os = "linux")]
impl ProcessGroupGuard {
    fn new(child: std::process::Child) -> Self {
        let pgid = child.id();
        Self { child: Some(child), pgid }
    }
    fn pgid(&self) -> u32 { self.pgid }
    fn child_mut(&mut self) -> &mut std::process::Child { self.child.as_mut().unwrap() }
    fn disarm(&mut self) { self.child = None; }
    fn kill_and_reap(&mut self) {
        if let Some(mut c) = self.child.take() {
            unsafe { libc::kill(-(self.pgid as libc::pid_t), libc::SIGKILL); }
            let _ = c.wait();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) { self.kill_and_reap(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn command_timeouts_match_design() {
        assert_eq!(Command::Add.timeout(), Duration::from_secs(100));
        assert_eq!(Command::Del.timeout(), Duration::from_secs(60));
        assert_eq!(Command::Check.timeout(), Duration::from_secs(60));
        assert_eq!(Command::Status.timeout(), Duration::from_secs(5));
        assert_eq!(Command::Version.timeout(), Duration::from_secs(5));
        assert_eq!(Command::Gc.timeout(), Duration::from_secs(60));
    }

    #[test]
    fn env_and_cni_args_match_spec_and_clear_host_env() {
        let args = PodArgs {
            namespace: "kube-system".into(),
            name: "coredns-1".into(),
            container_id: "a".repeat(64),
            uid: "uid-123".into(),
        };
        let cni_args = args.to_cni_args();
        assert_eq!(
            cni_args,
            format!(
                "IgnoreUnknown=1;K8S_POD_NAMESPACE=kube-system;K8S_POD_NAME=coredns-1;\
                 K8S_POD_INFRA_CONTAINER_ID={};K8S_POD_UID=uid-123",
                "a".repeat(64)
            )
        );
        let f = File::open("/dev/null").unwrap();
        let dirs = vec![PathBuf::from("/opt/cni/bin"), PathBuf::from("/usr/lib/cni")];
        let inv = Invocation {
            plugin_type: "flannel",
            file: &f,
            command: Command::Add,
            container_id: "pod1",
            netns: "/run/netns/kiri-1",
            ifname: "eth0",
            cni_args: &cni_args,
            bin_dirs: &dirs,
            stdin: b"{}",
            timeout_override: None,
            on_spawn: None,
            cancel: None,
        };
        let env: std::collections::BTreeMap<_, _> = inv.env_pairs().into_iter().collect();
        assert_eq!(env.len(), 7);
        assert_eq!(env["CNI_COMMAND"], "ADD");
        assert_eq!(env["CNI_CONTAINERID"], "pod1");
        assert_eq!(env["CNI_NETNS"], "/run/netns/kiri-1");
        assert_eq!(env["CNI_IFNAME"], "eth0");
        assert_eq!(env["CNI_PATH"], "/opt/cni/bin:/usr/lib/cni");
        assert_eq!(env["PATH"], FIXED_PATH);
    }

    #[test]
    fn semaphore_caps_concurrency_at_limit() {
        let sem = Arc::new(Semaphore::new(3));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..24 {
            let (s, a, p) = (Arc::clone(&sem), Arc::clone(&active), Arc::clone(&peak));
            handles.push(std::thread::spawn(move || {
                let _g = s.acquire();
                let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                p.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                a.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for h in handles { h.join().unwrap(); }
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[cfg(target_os = "linux")]
    mod linux_tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::sync::atomic::AtomicUsize;

        fn mk_dir(tag: &str) -> PathBuf {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "kiri-cni-4b1-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            p
        }

        fn write_exec_script(dir: &PathBuf, name: &str, body: &str) -> (PathBuf, File) {
            let p = dir.join(name);
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&p)
                .unwrap();
            (p, f)
        }

        #[test]
        fn fake_plugin_records_env_cwd_umask_and_stdin() {
            let dir = mk_dir("env");
            let (_, file) = write_exec_script(
                &dir,
                "recorder",
                "#!/bin/sh\necho CWD=$(pwd)\necho UMASK=$(umask)\nenv | sort\necho ---STDIN---\ncat\n",
            );
            let runner = Runner::default();
            let dirs = vec![dir.clone()];
            let inv = Invocation {
                plugin_type: "my-plugin",
                file: &file,
                command: Command::Add,
                container_id: "pod-abc",
                netns: "/run/netns/kiri-abc",
                ifname: "eth0",
                cni_args: "IgnoreUnknown=1;K8S_POD_NAME=web",
                bin_dirs: &dirs,
                stdin: b"{\"cniVersion\":\"1.0.0\",\"type\":\"my-plugin\"}",
                timeout_override: None,
                on_spawn: None,
                cancel: None,
            };
            // Run twice on the SAME File descriptor to prove /proc/self/fd re-opens at offset 0.
            for _ in 0..2 {
                let out = runner.run(&inv).expect("run recorder");
                assert_eq!(out.exit_code, Some(0));
                assert!(!out.stdout_truncated);
                let s = String::from_utf8(out.stdout).unwrap();
                assert!(s.contains("CWD=/\n"), "got: {s}");
                assert!(s.contains("UMASK=0022\n"), "got: {s}");
                assert!(s.contains("CNI_COMMAND=ADD\n"), "got: {s}");
                assert!(s.contains("CNI_CONTAINERID=pod-abc\n"), "got: {s}");
                assert!(s.contains("CNI_NETNS=/run/netns/kiri-abc\n"), "got: {s}");
                assert!(s.contains("CNI_IFNAME=eth0\n"), "got: {s}");
                assert!(s.contains("CNI_ARGS=IgnoreUnknown=1;K8S_POD_NAME=web\n"), "got: {s}");
                assert!(s.contains(&format!("PATH={FIXED_PATH}\n")), "got: {s}");
                assert!(!s.contains("HOME="), "host env leaked: {s}");
                assert!(s.ends_with("---STDIN---\n{\"cniVersion\":\"1.0.0\",\"type\":\"my-plugin\"}"), "got: {s}");
            }
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn swapped_binary_after_open_is_never_executed() {
            let dir = mk_dir("toctou");
            let (path, file) = write_exec_script(&dir, "plugin", "#!/bin/sh\necho ORIGINAL_INODE\n");
            // Atomically replace path on disk with a different inode AFTER opening `file`.
            let tmp = dir.join("plugin.new");
            fs::write(&tmp, "#!/bin/sh\necho SWAPPED_EVIL\n").unwrap();
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(&tmp, &path).unwrap();

            let runner = Runner::default();
            let dirs = vec![dir.clone()];
            let inv = Invocation {
                plugin_type: "plugin",
                file: &file,
                command: Command::Version,
                container_id: "",
                netns: "",
                ifname: "",
                cni_args: "",
                bin_dirs: &dirs,
                stdin: b"",
                timeout_override: None,
                on_spawn: None,
                cancel: None,
            };
            let out = runner.run(&inv).expect("run original fd");
            assert_eq!(out.exit_code, Some(0));
            assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "ORIGINAL_INODE");
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn hanger_and_grandchild_killed_by_process_group_on_timeout() {
            let dir = mk_dir("hang");
            let pidfile = dir.join("grandchild.pid");
            let (_, file) = write_exec_script(
                &dir,
                "hanger",
                &format!("#!/bin/sh\nsleep 60 &\necho $! > {}\nwait\n", pidfile.display()),
            );
            let runner = Runner::default();
            let dirs = vec![dir.clone()];
            let spawned_pgid = AtomicUsize::new(0);
            let cb = |pgid: u32| { spawned_pgid.store(pgid as usize, Ordering::SeqCst); };
            let inv = Invocation {
                plugin_type: "hanger",
                file: &file,
                command: Command::Add,
                container_id: "p1",
                netns: "",
                ifname: "eth0",
                cni_args: "",
                bin_dirs: &dirs,
                stdin: b"",
                timeout_override: Some(Duration::from_millis(250)),
                on_spawn: Some(&cb),
                cancel: None,
            };
            let err = runner.run(&inv).unwrap_err();
            assert!(matches!(err, ExecError::TimedOut(_)), "got {err:?}");
            assert!(spawned_pgid.load(Ordering::SeqCst) > 0);
            if let Ok(gp) = fs::read_to_string(&pidfile) {
                if let Ok(gpid) = gp.trim().parse::<i32>() {
                    // Wait briefly for kernel to clean up SIGKILLed grandchild.
                    let mut dead = false;
                    for _ in 0..40 {
                        if unsafe { libc::kill(gpid, 0) } != 0 {
                            dead = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    assert!(dead, "grandchild {gpid} survived process-group kill");
                }
            }
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn flooding_plugin_is_capped_without_pipe_deadlock() {
            let dir = mk_dir("flood");
            let (_, file) = write_exec_script(
                &dir,
                "flooder",
                "#!/bin/sh\ndd if=/dev/zero bs=65536 count=20 2>/dev/null\ndd if=/dev/zero bs=65536 count=4 >&2 2>/dev/null\n",
            );
            let runner = Runner::default();
            let dirs = vec![dir.clone()];
            let inv = Invocation {
                plugin_type: "flooder",
                file: &file,
                command: Command::Add,
                container_id: "p1",
                netns: "",
                ifname: "eth0",
                cni_args: "",
                bin_dirs: &dirs,
                stdin: b"hello",
                timeout_override: Some(Duration::from_secs(10)),
                on_spawn: None,
                cancel: None,
            };
            let out = runner.run(&inv).expect("flooder exits cleanly");
            assert_eq!(out.exit_code, Some(0));
            assert_eq!(out.stdout.len(), MAX_STDOUT);
            assert_eq!(out.stderr.len(), MAX_STDERR);
            assert!(out.stdout_truncated);
            assert!(out.stderr_truncated);
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn elf_binary_receives_plugin_type_as_arg0() {
            let dir = mk_dir("arg0");
            let sh = fs::OpenOptions::new().read(true).open("/bin/sh").expect("open /bin/sh");
            let runner = Runner::default();
            let dirs = vec![dir.clone()];
            let inv = Invocation {
                plugin_type: "multi-call-flannel",
                file: &sh,
                command: Command::Version,
                container_id: "",
                netns: "",
                ifname: "",
                cni_args: "",
                bin_dirs: &dirs,
                stdin: b"echo ARG0=$0\n",
                timeout_override: Some(Duration::from_secs(5)),
                on_spawn: None,
                cancel: None,
            };
            let out = runner.run(&inv).expect("run /bin/sh with custom arg0");
            assert_eq!(out.exit_code, Some(0));
            assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "ARG0=multi-call-flannel");
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn thousand_concurrent_runs_under_busy_tokio_runtime_never_deadlock() {
            let dir = mk_dir("stress1000");
            let true_file = fs::OpenOptions::new()
                .read(true)
                .open("/bin/true")
                .expect("open /bin/true");
            let true_file = Arc::new(true_file);
            let runner = Runner::default();
            let dirs = Arc::new(vec![dir.clone()]);

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .max_blocking_threads(32)
                .build()
                .unwrap();

            rt.block_on(async {
                // Keep heap allocator & OS threads busy while 1000 fork/execs run.
                let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let mut noise = Vec::new();
                for _ in 0..4 {
                    let s = Arc::clone(&stop);
                    noise.push(std::thread::spawn(move || {
                        while !s.load(Ordering::Relaxed) {
                            let _v: Vec<u8> = vec![42u8; 4096];
                            std::thread::yield_now();
                        }
                    }));
                }

                let mut tasks = Vec::with_capacity(1000);
                for _ in 0..1000 {
                    let r = runner.clone();
                    let f = Arc::clone(&true_file);
                    let d = Arc::clone(&dirs);
                    tasks.push(tokio::task::spawn_blocking(move || {
                        let inv = Invocation {
                            plugin_type: "true",
                            file: &f,
                            command: Command::Version,
                            container_id: "",
                            netns: "",
                            ifname: "",
                            cni_args: "",
                            bin_dirs: &d,
                            stdin: b"",
                            timeout_override: Some(Duration::from_secs(10)),
                            on_spawn: None,
                            cancel: None,
                        };
                        let out = r.run(&inv).expect("run /bin/true");
                        assert_eq!(out.exit_code, Some(0));
                    }));
                }

                for t in tasks {
                    t.await.unwrap();
                }
                stop.store(true, Ordering::Relaxed);
                for n in noise {
                    n.join().unwrap();
                }
            });
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn cancellation_kills_plugin_and_grandchild_promptly() {
            let dir = mk_dir("cancel");
            let pid_file = dir.join("grandchild.pid");
            let (_, file) = write_exec_script(
                &dir,
                "hanger",
                &format!(
                    "#!/bin/sh\nsleep 30 &\necho $! > {}\nexec sleep 30\n",
                    pid_file.display()
                ),
            );
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel2 = Arc::clone(&cancel);
            let killer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                cancel2.store(true, Ordering::Release);
            });
            let runner = Runner::new(2);
            let t0 = std::time::Instant::now();
            let inv = Invocation {
                plugin_type: "hanger",
                file: &file,
                command: Command::Add,
                container_id: "pod-cancel",
                netns: "/run/netns/p",
                ifname: "eth0",
                cni_args: "",
                bin_dirs: &[dir.clone()],
                stdin: b"",
                timeout_override: Some(Duration::from_secs(30)),
                on_spawn: None,
                cancel: Some(&cancel),
            };
            let err = runner.run(&inv).unwrap_err();
            let elapsed = t0.elapsed();
            killer.join().unwrap();
            assert!(matches!(err, ExecError::Cancelled), "expected Cancelled, got {err:?}");
            assert!(elapsed < Duration::from_secs(2), "cancel took too long: {elapsed:?}");
            if let Ok(s) = fs::read_to_string(&pid_file) {
                if let Ok(gpid) = s.trim().parse::<libc::pid_t>() {
                    let mut dead = false;
                    for _ in 0..40 {
                        if unsafe { libc::kill(gpid, 0) } != 0 {
                            dead = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    assert!(dead, "grandchild {gpid} survived cancellation kill");
                }
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

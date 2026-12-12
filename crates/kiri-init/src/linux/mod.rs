mod agent;
mod apparmor;
mod cgroup;
mod container;
mod devices;
mod devsync;
mod disk;
mod copy;
mod dns;
mod fsnotify;
mod firewall;
mod fsview;
mod hostopts;
mod inroot;
mod keeper;
mod layers;
mod localtime;
mod logwriter;
mod net;
mod netlink;
mod netns;
mod outbox;
mod peer;
mod peerio;
mod pid1;
mod relay;
mod rmtree;
mod roots;
mod rosetta;
mod seccomp;
mod selinux;
mod stepdiff;
mod stepmounts;
mod stepssh;
mod swap;
mod sys;
mod tarnum;
mod transport;
mod trim;
mod usb;
mod usage;
mod volmount;

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use kiri_proto::{HOST_PORT, Hello, Msg, PROTOCOL};

use sys::{boottime_ns, check, mount};

/// Where images and containers live: the data disk if attached, else tmpfs.
const DATA: &str = "/var/lib/kiri";

pub fn main() {
    install_panic_hook();
    let init_start_ns = boottime_ns();
    let result = run(init_start_ns);
    if let Err(e) = &result {
        // Nothing above us can handle this; say why on the console and stop.
        eprintln!("kiri-init: {e}");
    }
    if transport::is_host_process() || std::process::id() != 1 {
        std::process::exit(i32::from(result.is_err()));
    }
    power_off();
}

/// Stack buffer size for panic reporting: avoids heap allocation in the panic
/// hook so panics during OOM or inside `eprintln!` still log cleanly.
const PANIC_BUF_LEN: usize = 512;

/// With `panic = "abort"`, a panic in PID 1 or the host agent would otherwise
/// abort without leaving a message on the console/stderr. Format into a fixed
/// stack buffer and write directly to `STDERR_FILENO` via `libc::write` (no
/// heap allocation and no `std::io::stderr()` RefCell/lock, so a panic during
/// OOM or inside `eprintln!` argument formatting cannot double-panic).
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let payload = info
            .payload()
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str));
        let location = info.location().map(|l| (l.file(), l.line()));
        let mut buf = [0u8; PANIC_BUF_LEN];
        let msg = format_panic_message(&mut buf, location, payload);
        write_stderr_all(msg);
    }));
}

fn format_panic_message<'a>(
    buf: &'a mut [u8],
    location: Option<(&str, u32)>,
    payload: Option<&str>,
) -> &'a [u8] {
    if buf.is_empty() {
        return &[];
    }
    let what = payload.unwrap_or("a panic payload that is not a string");
    let mut cur = io::Cursor::new(&mut *buf);
    let res = match location {
        Some((file, line)) => write!(cur, "kiri-init: panic at {file}:{line}: {what}\n"),
        None => write!(cur, "kiri-init: panic at <unknown location>: {what}\n"),
    };
    let len = cur.position() as usize;
    if res.is_err() {
        let mut end = len.min(buf.len() - 1);
        // Back up past any UTF-8 continuation bytes so truncation ends on a
        // character boundary before overwriting the final byte with '\n'.
        while end > 0 && (buf[end] & 0b1100_0000) == 0b1000_0000 {
            end -= 1;
        }
        buf[end] = b'\n';
        return &buf[..=end];
    }
    &buf[..len]
}

fn write_stderr_all(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: writing a valid stack slice directly to STDERR_FILENO.
        let n = unsafe { libc::write(libc::STDERR_FILENO, bytes.as_ptr().cast(), bytes.len()) };
        if n > 0 {
            bytes = &bytes[n as usize..];
        } else if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else {
            break;
        }
    }
}

fn run(init_start_ns: u64) -> io::Result<()> {
    // Before anything starts: every container and step inherits them.
    engine_rlimits();
    let mut node_daemon = None;
    let paths = if transport::is_host_process() || std::process::id() != 1 {
        match parse_args(std::env::args_os().skip(1))? {
            InitMode::ScopeHelper => {
                // Minimal helper process placed inside a newly created systemd
                // transient scope (`PIDs=[helper_pid]`) until the container/holder
                // clones into it via CLONE_INTO_CGROUP, then exits on stdin EOF
                // (Pieces 3g-2 & 3g-3).
                let mut b = [0u8; 1];
                loop {
                    // SAFETY: reading 1 byte from STDIN_FILENO until EOF/error.
                    let n = unsafe { libc::read(libc::STDIN_FILENO, b.as_mut_ptr().cast(), 1) };
                    if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Ok(());
                }
            }
            InitMode::Keeper { pod_id } => {
                transport::mark_host_process();
                return keeper::run_keeper(&pod_id);
            }
            InitMode::Node => {
                if !transport::is_host_process() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "KIRI_AGENT_DIR must be set for host agent"));
                }
                sys::set_proc_name(c"kiri-agent");
                node_daemon = Some(keeper::capture_parent_daemon_exe());
                host_dirs(true)?
            }
            InitMode::Default => {
                if !transport::is_host_process() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "kiri-init must run as PID 1, with KIRI_AGENT_DIR, or with --keeper <pod-id>",
                    ));
                }
                host_dirs(false)?
            }
        }
    } else {
        leave_initramfs()?;
        mount_kernel_filesystems()?;
        sys::sethostname(b"kiri")?;
        // Containers may bind the VM's /etc/hostname, as on a Linux host.
        let _ = std::fs::write("/etc/hostname", "kiri\n");
        sys::loopback_up()?;
        data_dirs()?
    };

    // Only processes under this exact cgroup are taken as Kiri's containers.
    peerio::set_containers_cgroup(&paths.cgroup);
    let served = serve(&paths, init_start_ns, node_daemon);
    if transport::is_host_process() {
        // However the agent stops (Shutdown, its daemon gone, SIGTERM, an
        // error), nothing of the engine stays behind on a Linux host.
        // In node mode (Piece 3f-2, p9), preserve IPv6 forwarding because
        // CNI plugins and running pods rely on it across agent restarts.
        container::sweep(&paths, &paths.cgroup);
        net::remove_host_network(node_daemon.is_some());
    }
    served
}

/// Operating mode parsed from host-side arguments.
#[derive(Debug, PartialEq, Eq)]
enum InitMode {
    Default,
    Node,
    Keeper { pod_id: String },
    ScopeHelper,
}

/// A host agent's or keeper's arguments:
/// - none -> default host agent
/// - `--node` -> Kubernetes node agent (the only way kiri-init learns node
///   mode; it never reads `cri.toml`)
/// - `--keeper <64-hex pod-id>` -> per-pod keeper process
/// - `--scope-helper` -> short-lived systemd scope bootstrap helper (exits on stdin EOF)
///
/// Anything else is refused rather than ignored. In the VM (PID 1), the kernel
/// passes init what it does not know of its command line; none is read.
fn parse_args(args: impl Iterator<Item = std::ffi::OsString>) -> io::Result<InitMode> {
    let mut iter = args;
    let Some(first) = iter.next() else {
        return Ok(InitMode::Default);
    };
    match first.to_str() {
        Some("--node") => {
            if let Some(extra) = iter.next() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown argument {extra:?}")));
            }
            Ok(InitMode::Node)
        }
        Some("--scope-helper") => {
            if let Some(extra) = iter.next() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown argument {extra:?}")));
            }
            Ok(InitMode::ScopeHelper)
        }
        Some("--keeper") => {
            let Some(id_os) = iter.next() else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "--keeper requires a 64-hex pod id"));
            };
            if let Some(extra) = iter.next() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown argument {extra:?}")));
            }
            let Some(id) = id_os.to_str() else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid non-utf8 pod id"));
            };
            if !kiri_proto::is_valid_pod_id(id) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid pod id {id:?}")));
            }
            Ok(InitMode::Keeper { pod_id: id.to_owned() })
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown argument {first:?}"))),
    }
}

/// Sets the limits containers and build steps inherit (hostopts::agent_rlimits),
/// each on its own: one refused is said and the others are still set.
fn engine_rlimits() {
    for lim in hostopts::agent_rlimits() {
        if let Err(e) = hostopts::set_rlimits(&[lim]) {
            eprintln!("kiri-init: resource limits: {e}");
        }
    }
}

const STORE_ID_FILE: &str = ".store-id";

fn is_valid_store_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Reads `<data_dir>/.store-id` if valid (32 ASCII hex characters on a regular
/// file), or generates a fresh 128-bit random hex ID from `/dev/urandom`, writes
/// it atomically via `sync_all` + `rename`, and fsyncs the parent directory.
pub(crate) fn ensure_store_id(data_dir: &std::path::Path) -> io::Result<String> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(STORE_ID_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && meta.file_type().is_file()
        && let Ok(f) = File::open(&path)
    {
        let mut raw = String::new();
        if f.take(65).read_to_string(&mut raw).is_ok() {
            let trimmed = raw.trim();
            if is_valid_store_id(trimmed) {
                return Ok(trimmed.to_ascii_lowercase());
            }
        }
    }

    let mut entropy = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut entropy)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(32);
    for b in entropy {
        id.push(HEX[(b >> 4) as usize] as char);
        id.push(HEX[(b & 0xf) as usize] as char);
    }

    let tmp = data_dir.join(format!("{STORE_ID_FILE}.tmp-{}-{}", std::process::id(), &id[..8]));
    let write_res = (|| -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(id.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &path)?;
        File::open(data_dir)?.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(id)
}

fn serve(paths: &container::Paths, init_start_ns: u64, node_daemon: Option<keeper::DaemonExe>) -> io::Result<()> {
    let data_root = paths.layers.parent().unwrap_or_else(|| std::path::Path::new(DATA));
    let store_id = ensure_store_id(data_root)?;
    let mut conn = dial_host()?;
    let (mem_total_kib, mem_available_kib) = meminfo();
    let mut out = Vec::with_capacity(256);
    Msg::Hello(Hello { protocol: PROTOCOL, init_start_ns, ready_ns: boottime_ns(), mem_total_kib, mem_available_kib, store_id: &store_id })
        .encode(&mut out);
    conn.write_all(&out)?;
    agent::serve(conn, paths, node_daemon)
}

/// Temporary ext4 repair and offline resize tools unpacked from `initramfs.cpio`
/// at boot and unlinked right after `/var/lib/kiri` is mounted so steady-state
/// guest tmpfs usage stays at zero extra bytes (#1118).
const BOOT_FS_TOOLS: &[&str] = &[
    "/sbin/e2fsck",
    "/sbin/resize2fs",
    "/lib/ld-musl-aarch64.so.1",
    "/lib/ld-musl-x86_64.so.1",
    "/usr/lib/libext2fs.so.2",
    "/usr/lib/libe2p.so.2",
    "/usr/lib/libcom_err.so.2",
    "/usr/lib/libblkid.so.1",
    "/usr/lib/libuuid.so.1",
    "/usr/lib/libeconf.so.0",
];

fn stage_boot_fs_tools_into_root() {
    for &src in BOOT_FS_TOOLS {
        let p = std::path::Path::new(src);
        if !p.is_file() {
            continue;
        }
        let dst = PathBuf::from(format!("/root{src}"));
        if let Some(parent) = dst.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::copy(p, &dst).is_ok() {
            let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_file(p);
    }
    for dir in ["/sbin", "/usr/lib", "/usr", "/lib"] {
        let _ = std::fs::remove_dir(dir);
    }
}

fn cleanup_boot_fs_tools() {
    if transport::is_host_process() {
        return;
    }
    for &path in BOOT_FS_TOOLS {
        let _ = std::fs::remove_file(path);
    }
    // Keep `/lib` and `/lib/modules` intact for containers such as kind.
    for dir in ["/sbin", "/usr/lib", "/usr"] {
        let _ = std::fs::remove_dir(dir);
    }
}

/// Re-roots PID 1 onto a tmpfs. The kernel refuses pivot_root while the
/// current root is the initramfs, and containers need pivot_root (chroot
/// alone can be escaped). This is what switch_root does for normal systems.
fn leave_initramfs() -> io::Result<()> {
    sys::mkdir(c"/root", 0o755);
    mount(c"root", c"/root", c"tmpfs", 0, Some(c"mode=0755"))?;
    // /lib/modules for containers that bind it (kind does); the kernel has
    // no modules, so it stays empty.
    for d in [c"/root/dev", c"/root/proc", c"/root/sys", c"/root/run", c"/root/tmp", c"/root/etc", c"/root/var", c"/root/lib", c"/root/lib/modules"] {
        sys::mkdir(d, 0o755);
    }
    stage_boot_fs_tools_into_root();
    // Free the initramfs copy of this binary; the running image stays mapped.
    let _ = std::fs::remove_file("/init");
    // SAFETY: plain path syscalls with valid NUL-terminated strings.
    unsafe {
        check(libc::chdir(c"/root".as_ptr()) as _, "chdir /root")?;
        check(libc::mount(c".".as_ptr(), c"/".as_ptr(), std::ptr::null(), libc::MS_MOVE, std::ptr::null()) as _, "move root")?;
        check(libc::chroot(c".".as_ptr()) as _, "chroot")?;
        check(libc::chdir(c"/".as_ptr()) as _, "chdir /")?;
    }
    // The console descriptors were opened from the old root's /dev/console
    // and keep working; nothing else refers to the initramfs any more.
    Ok(())
}

fn mount_kernel_filesystems() -> io::Result<()> {
    let nosuid_nodev_noexec = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let m = |src, target: &std::ffi::CStr, fstype, flags, data| {
        sys::mkdir(target, 0o755);
        mount(src, target, fstype, flags, data)
    };
    m(c"proc", c"/proc", c"proc", nosuid_nodev_noexec, None)?;
    m(c"sysfs", c"/sys", c"sysfs", nosuid_nodev_noexec, None)?;
    m(c"devtmpfs", c"/dev", c"devtmpfs", libc::MS_NOSUID, Some(c"mode=0755"))?;
    m(c"devpts", c"/dev/pts", c"devpts", libc::MS_NOSUID | libc::MS_NOEXEC, Some(c"ptmxmode=0666,mode=0620"))?;
    m(c"shm", c"/dev/shm", c"tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some(c"mode=1777"))?;
    m(c"cgroup2", c"/sys/fs/cgroup", c"cgroup2", nosuid_nodev_noexec, Some(c"nsdelegate,memory_recursiveprot"))?;
    m(c"run", c"/run", c"tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some(c"mode=0755"))?;
    m(c"tmp", c"/tmp", c"tmpfs", libc::MS_NOSUID | libc::MS_NODEV, Some(c"mode=1777"))?;
    Ok(())
}

/// On a Linux host: images and containers under /var/lib/kiri, as in the
/// VM, and containers under the `kiri` cgroup.
///
/// /var/lib/kiri is 0710 (the kiri group may pass through it, no one may
/// list it) and what is under it 0700: layer contents and container
/// directories are root's; containers reach them through their mounts. An
/// existing tree is tightened too, in case an older build left it 0755.
/// The umask is set here, not inherited: the unit's UMask=0027 is right for
/// the daemon, but the files this process makes for containers (their
/// /etc/hosts and resolv.conf, bind-mount targets, new volumes) and the
/// umask the containers' own processes start with must stay conventional
/// (022), or nothing running as a non-root user in a container could read
/// its own resolv.conf.
fn host_dirs(node: bool) -> io::Result<container::Paths> {
    // SAFETY: umask only changes this process's file-creation mask.
    unsafe { libc::umask(0o022) };
    let root = PathBuf::from(DATA);
    let data = std::env::var_os("KIRI_AGENT_DATA").map(PathBuf::from).filter(|p| p.is_absolute() && p != &root);
    let own_root = data.as_deref().unwrap_or(&root);
    // Claim the network namespace BEFORE touching `/var/lib/kiri` mounts so a
    // second engine never detaches a running engine's mount before failing (#443).
    // When this data directory's own `agent.lock` is held (for example by a
    // frozen container child that inherited `@kiri-engine-netns` before closing
    // descriptors when the old agent died), reclaim our own lock and sweep our
    // own recorded cgroup first, then claim the network namespace.
    if let Err(e) = net::claim_host_netns() {
        if e.kind() == io::ErrorKind::AddrInUse && is_file_locked(&own_root.join("agent.lock")) {
            take_over(own_root, || sweep_recorded_cgroup(own_root))?;
            net::claim_host_netns()?;
        } else {
            return Err(e);
        }
    }
    if let Some(data) = &data {
        mount_agent_data_checked(data, &root, node, &keeper::keeper_root_path())?;
    } else {
        detach_deleted_bind_mount(&root);
    }
    if let Some(kind) = sys::detect_readonly_fs(&root) {
        return Err(sys::readonly_storage_error(kind));
    }
    let mkdir = |p: &std::path::Path, mode: u32| -> io::Result<()> {
        std::fs::create_dir_all(p)?;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
    };
    mkdir(&root, 0o710)?;
    mkdir(&root.join("volumes"), 0o700)?;
    mkdir(&root.join(".trash"), 0o700)?;
    // What a dead agent left running can hold its lock (see `take_over`).
    if AGENT_LOCK.get().is_none() {
        take_over(&root, || sweep_recorded_cgroup(&root))?;
    }
    let (cgroup_root, cgroup) = host_cgroup(node)?;
    let paths = container::Paths {
        layers: root.join("layers"),
        containers: root.join("containers"),
        cgroup,
        cgroup_root,
        run_dir: PathBuf::from("/run/kiri"),
        record_extra_cgroups: true,
    };
    mkdir(&paths.layers, 0o700)?;
    mkdir(&paths.containers, 0o700)?;
    // What an agent that died uncleanly left running: under the cgroup it
    // used (recorded below), and under this one.
    let record = root.join("agent.cgroup");
    if let Ok(old) = std::fs::read_to_string(&record) {
        let old = PathBuf::from(old.trim());
        if old != paths.cgroup && is_cgroup2_dir(&old) {
            container::sweep(&paths, &old);
        }
    }
    container::sweep(&paths, &paths.cgroup);
    sweep_extra_cgroups(&root, &paths.cgroup_root);
    std::fs::write(&record, paths.cgroup.as_os_str().as_encoded_bytes())?;
    std::env::set_current_dir(&paths.layers)?;
    Ok(paths)
}

/// Bind-mounts `src` (the chosen folder's `agent` directory, from
/// `KIRI_AGENT_DATA`) onto `target` (`/var/lib/kiri`) so every agent path stays
/// under `/var/lib/kiri` while living on the chosen disk. No-op when `src` is
/// already mounted there; detaches any other mount on `target` first.
///
/// In node mode (`node == true`), refuses to change the bind mount while any
/// pod keeper under `keeper_root` is live (design.md K13, Piece 3o-2), leaving
/// the existing mount and every keeper's roots untouched.
pub fn mount_agent_data_checked(
    src: &std::path::Path,
    target: &std::path::Path,
    node: bool,
    keeper_root: &std::path::Path,
) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    std::fs::create_dir_all(src)?;
    std::fs::create_dir_all(target)?;
    let (sm, tm) = (std::fs::metadata(src)?, std::fs::metadata(target)?);
    if (sm.dev(), sm.ino()) == (tm.dev(), tm.ino()) {
        return Ok(());
    }
    if node && keeper::any_live_keeper(keeper_root) {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!(
                "refusing to change KIRI_AGENT_DATA bind on {} to {} while pod keepers are live; run `kiri keeper restart` after draining",
                target.display(),
                src.display()
            ),
        ));
    }
    let c_target = CString::new(target.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|m| is_mounted_at(&m, target)) {
        // SAFETY: valid NUL-terminated path; detaches a stale mount at `target`.
        unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH) };
    }
    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: valid NUL-terminated paths for a bind mount (fstype and data unused).
    check(unsafe { libc::mount(c_src.as_ptr(), c_target.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) } as _, "bind-mount KIRI_AGENT_DATA").map(drop)
}

/// If `target` (`/var/lib/kiri`) is currently covered by a stale bind mount
/// whose backing directory was deleted (`st_nlink == 0`), detaches it so
/// `create_dir_all` can use the underlying `/var/lib/kiri` directory instead
/// of failing with `ENOENT`. Real filesystem roots always have `st_nlink >= 2`.
fn detach_deleted_bind_mount(target: &std::path::Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let Ok(c_target) = CString::new(target.as_os_str().as_bytes()) else { return };
    for _ in 0..4 {
        let Ok(md) = std::fs::symlink_metadata(target) else { break };
        if md.file_type().is_symlink() || md.nlink() != 0 {
            break;
        }
        if !std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|m| is_mounted_at(&m, target)) {
            break;
        }
        // SAFETY: valid NUL-terminated non-symlink mountpoint; `UMOUNT_NOFOLLOW`
        // prevents following any racing symlink replacement.
        if unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } != 0 {
            eprintln!("kiri-init: detach deleted bind mount on {}: {}", target.display(), io::Error::last_os_error());
            break;
        }
    }
}

/// Whether `/proc/self/mountinfo` lists a mount whose target is `target`.
fn is_mounted_at(mountinfo: &str, target: &std::path::Path) -> bool {
    let want = target.to_string_lossy();
    mountinfo.lines().any(|line| {
        let Some((before, _)) = line.split_once(" - ") else { return false };
        before.split_whitespace().nth(4).is_some_and(|mp| unescape_mount_path(mp) == want)
    })
}

/// The lock on a Linux host's data directory, held while the agent runs.
static AGENT_LOCK: std::sync::OnceLock<File> = std::sync::OnceLock::new();

/// Whether `path` exists and another open file description currently holds an
/// exclusive `flock` on it, without creating `path` or keeping a lock.
fn is_file_locked(path: &std::path::Path) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(file) = File::open(path) else {
        return false;
    };
    // SAFETY: non-blocking `flock` probe on a descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        false
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK)
    }
}

/// Sweeps containers recorded in `root/agent.cgroup` by a previous agent of
/// this data directory.
fn sweep_recorded_cgroup(root: &std::path::Path) {
    let Ok(old) = std::fs::read_to_string(root.join("agent.cgroup")) else { return };
    let old = PathBuf::from(old.trim());
    if is_cgroup2_dir(&old) {
        let paths = container::Paths {
            layers: root.join("layers"),
            containers: root.join("containers"),
            cgroup: old.clone(),
            cgroup_root: old.clone(),
            run_dir: PathBuf::from("/run/kiri"),
            record_extra_cgroups: true,
        };
        container::sweep(&paths, &old);
    }
    if let Ok(cg_root) = cgroup2_root() {
        sweep_extra_cgroups(root, &cg_root);
    }
}

/// Ensures `cgroup_root/<parent>` exists strictly under `cgroup_root` without
/// traversing symlinks, and enables available cgroup v2 controllers along the
/// chain (Piece 3f-1b).
pub fn ensure_cgroup_parent(cgroup_root: &std::path::Path, parent: &str) -> io::Result<PathBuf> {
    let norm = hostopts::validate_cgroup_parent(parent)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid cgroup_parent {parent:?}")))?;
    let mut cur = cgroup_root.to_path_buf();
    for seg in norm.trim_start_matches('/').split('/') {
        let next = cur.join(seg);
        match std::fs::symlink_metadata(&next) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("cgroup parent {} is not a real directory", next.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(&next)?;
            }
            Err(e) => return Err(e),
        }
        for c in ["+cpu", "+memory", "+pids", "+cpuset", "+io", "+hugetlb"] {
            let _ = std::fs::write(cur.join("cgroup.subtree_control"), c);
        }
        cur = next;
    }
    for c in ["+cpu", "+memory", "+pids", "+cpuset", "+io", "+hugetlb"] {
        let _ = std::fs::write(cur.join("cgroup.subtree_control"), c);
    }
    Ok(cur)
}

/// Verifies that an existing systemd scope cgroup directory `cgroup_root/<scope>`
/// exists strictly under `cgroup_root` with no symlinks along any path segment
/// (Pieces 3g-2 & 3g-3). Never creates or modifies directories.
pub fn verify_existing_cgroup(cgroup_root: &std::path::Path, path: &str) -> io::Result<PathBuf> {
    let norm = hostopts::validate_cgroup_parent(path)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid cgroup scope path {path:?}")))?;
    let mut cur = cgroup_root.to_path_buf();
    for seg in norm.trim_start_matches('/').split('/') {
        let next = cur.join(seg);
        let md = std::fs::symlink_metadata(&next)?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cgroup scope {} is not a real directory", next.display()),
            ));
        }
        cur = next;
    }
    Ok(cur)
}

/// Appends a custom container cgroup path to `<data_root>/agent.cgroups` so
/// the next agent's startup sweep kills and removes it if this agent crashes.
pub fn record_extra_cgroup(data_root: &std::path::Path, cgroup: &std::path::Path) {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(text) = cgroup.to_str() else { return };
    if text.contains('\n') {
        return;
    }
    let path = data_root.join("agent.cgroups");
    if let Ok(existing) = std::fs::read_to_string(&path)
        && existing.lines().any(|l| l == text)
    {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&path) {
        let _ = writeln!(f, "{text}");
    }
}

/// Sweeps any container cgroups recorded in `<data_root>/agent.cgroups` that
/// lie strictly beneath `cgroup_root`.
fn sweep_extra_cgroups(data_root: &std::path::Path, cgroup_root: &std::path::Path) {
    let path = data_root.join("agent.cgroups");
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let cg = PathBuf::from(line);
        let safe = cg != cgroup_root
            && cg.starts_with(cgroup_root)
            && cg.components().all(|c| !matches!(c, std::path::Component::ParentDir))
            && std::fs::symlink_metadata(&cg).is_ok_and(|m| !m.file_type().is_symlink());
        if safe && is_cgroup2_dir(&cg) {
            container::sweep_single_cgroup(&cg);
        }
    }
    let _ = std::fs::remove_file(&path);
}

/// One agent per data directory on a Linux host: takes `agent.lock` (an
/// flock, released when the process ends however it ends). An agent that
/// still holds it is stopped if its daemon is gone (an orphan: SIGTERM, so
/// it cleans up, then SIGKILL), and waited for a few seconds otherwise (a
/// daemon still shutting down); if it stays, starting fails and says why
/// rather than failing later on its sockets and ports.
///
/// The lock can outlive the agent that took it: a child it cloned holds a
/// copy of the descriptor until it closes it, and one that hung before
/// then (a container's first process stuck before its root was in place)
/// kept it for good, so every later agent gave up here. Once the holder is
/// gone, `leftovers` stops what this data directory's containers left
/// running (the old agent's containers, which the start-up sweep stops
/// anyway), once, and the lock is tried again.
fn take_over(root: &std::path::Path, leftovers: impl Fn()) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let path = root.join("agent.lock");
    let mut file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&path)?;
    let locked = |f: &File| {
        // SAFETY: flock on a descriptor we own.
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    };
    let start = std::time::Instant::now();
    let mut signalled = None;
    let mut swept = false;
    while !locked(&file) {
        let mut text = String::new();
        let _ = (&file).read_to_string(&mut text);
        let _ = std::io::Seek::rewind(&mut file);
        let old: libc::pid_t = text.trim().parse().unwrap_or(0);
        let daemon = parent_of(old);
        let orphan = old > 0 && !daemon.is_some_and(is_daemon);
        let waited = start.elapsed();
        // Gone: whatever holds the lock now is something it left running.
        if orphan && !swept && daemon.is_none() {
            eprintln!("kiri-init: agent {old} is gone but its lock is held: stopping the containers it left");
            leftovers();
            swept = true;
            continue;
        }
        if orphan && signalled.is_none() {
            eprintln!("kiri-init: stopping agent {old}, left running by a daemon that is gone");
            // SAFETY: signalling the process that holds our data directory's lock.
            unsafe { libc::kill(old, libc::SIGTERM) };
            signalled = Some(waited);
        } else if orphan && signalled.is_some_and(|t| waited - t > std::time::Duration::from_secs(5)) {
            // SAFETY: as above; it did not stop on SIGTERM.
            unsafe { libc::kill(old, libc::SIGKILL) };
        }
        if waited > std::time::Duration::from_secs(8) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("another Kiri engine is running on this machine (agent {old}, daemon {}): stop it first", daemon.unwrap_or(0)),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    file.set_len(0)?;
    use std::os::unix::fs::FileExt;
    file.write_all_at(format!("{}\n", std::process::id()).as_bytes(), 0)?;
    let _ = AGENT_LOCK.set(file);
    Ok(())
}

/// A live process's parent, from /proc/<pid>/stat.
fn parent_of(pid: libc::pid_t) -> Option<libc::pid_t> {
    if pid <= 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // pid (comm) state ppid …; comm may hold spaces and parentheses.
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// Whether a process is a `kiri daemon` (by its arguments: the binary may
/// have any name). PID 1 or a subreaper adopting an orphan is not.
fn is_daemon(pid: libc::pid_t) -> bool {
    pid > 1 && std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == b"daemon"))
}

fn is_cgroup2_dir(path: &std::path::Path) -> bool {
    path.is_absolute() && path.is_dir() && sys::is_cgroup2(path)
}

/// The cgroup v2 path relative to the unified hierarchy root from `/proc/self/cgroup`.
fn cgroup2_rel(proc_cgroup: &str) -> String {
    proc_cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("/").trim().trim_start_matches('/').to_owned()
}

/// Unescapes `/proc/self/mountinfo` octal escapes (`\040`, `\011`, `\012`, `\134`).
fn unescape_mount_path(raw: &str) -> String {
    sys::unescape_mount_path(raw)
}

/// Writable `cgroup2` mounts visible in `/proc/self/mountinfo`, ordered by
/// preference: `/sys/fs/cgroup`, `/sys/fs/cgroup/unified` (stock WSL 2 and
/// hybrid systemd), other mounts under `/sys/fs/cgroup/`, then any other
/// top-level (`root == "/"`) mount. Overmounted entries (for example `tmpfs`
/// stacked over an earlier `cgroup2` mount) are excluded because only the last
/// mount on each path is active.
fn cgroup2_mounts(mountinfo: &str) -> Vec<PathBuf> {
    struct Entry {
        fstype: String,
        root: String,
        rw: bool,
    }
    let has_ro = |opts: &str| opts.split(',').any(|o| o == "ro");
    let mut active: std::collections::BTreeMap<String, Entry> = std::collections::BTreeMap::new();
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else { continue };
        let mut b = before.split_whitespace();
        let (Some(_id), Some(_parent), Some(_dev), Some(root), Some(mp), Some(mopts)) =
            (b.next(), b.next(), b.next(), b.next(), b.next(), b.next())
        else {
            continue;
        };
        let mut a = after.split_whitespace();
        let (Some(fstype), Some(_src), Some(sopts)) = (a.next(), a.next(), a.next()) else { continue };
        let mp = unescape_mount_path(mp);
        active.insert(
            mp,
            Entry { fstype: fstype.to_owned(), root: unescape_mount_path(root), rw: !has_ro(mopts) && !has_ro(sopts) },
        );
    }
    let mut found: Vec<(u8, PathBuf)> = active
        .into_iter()
        .filter(|(mp, e)| e.fstype == "cgroup2" && e.rw && mp != DATA && !mp.starts_with("/var/lib/kiri/"))
        .map(|(mp, e)| {
            let tier = if mp == "/sys/fs/cgroup" {
                0
            } else if mp == "/sys/fs/cgroup/unified" {
                1
            } else if mp.starts_with("/sys/fs/cgroup/") && e.root == "/" {
                2
            } else if e.root == "/" {
                3
            } else {
                4
            };
            (tier, PathBuf::from(mp))
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    found.into_iter().map(|(_, p)| p).collect()
}

/// Finds an already-mounted writable `cgroup2` hierarchy (unified
/// `/sys/fs/cgroup`, stock WSL 2's `/sys/fs/cgroup/unified`, or another
/// mountpoint), or mounts one when none is present yet.
fn cgroup2_root() -> io::Result<PathBuf> {
    let is_usable = |p: &std::path::Path| sys::is_cgroup2(p) && p.join("cgroup.controllers").exists();
    let default = PathBuf::from("/sys/fs/cgroup");
    if is_usable(&default) {
        return Ok(default);
    }
    if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") {
        for cand in cgroup2_mounts(&mountinfo) {
            if is_usable(&cand) {
                return Ok(cand);
            }
        }
    }
    let unified = PathBuf::from("/sys/fs/cgroup/unified");
    if is_usable(&unified) {
        return Ok(unified);
    }
    mount_cgroup2(&default)
}

/// The cgroup containers go under on a Linux host, chosen as dockerd and
/// containerd choose theirs on cgroup v2:
///
/// - In a cgroup delegated to Kiri (a systemd service with `Delegate=yes`,
///   or one made for it that holds only the daemon and this agent): those
///   processes, and no others, move to its `kiri-host` leaf, so it can hand
///   controllers down; containers go in its `kiri`.
/// - At the root of a cgroup namespace that holds processes (Kiri inside a
///   container): they move to a `kiri-host` leaf, as Docker-in-Docker's
///   entrypoint does; containers go in `kiri` beside it.
/// - Anywhere else (a login session, WSL's `init.scope`: cgroups shared
///   with processes that are not Kiri's): nothing moves, and containers go
///   in `kiri` at the top of the hierarchy, as dockerd's cgroupfs driver
///   puts them in `docker`. Moving every process of a shared cgroup took
///   WSL's own along, one level deeper on every start.
///
/// Started again from inside a `kiri-host` leaf (the daemon stays there
/// when its agent restarts), it is not nested again.
///
/// On a Kubernetes node (`node`), nothing moves and no controller is
/// enabled in the agent's own cgroup, the unit's: with `KillMode=process`
/// (node.conf), systemd could not start the next daemon in a cgroup that
/// hands down controllers (cgroup v2's no-internal-process rule,
/// 219/CGROUP), and `DelegateSubgroup=`, which would avoid it, needs
/// systemd 254. Containers go in `kiri` at the top, containerd's cgroupfs
/// layout, with controllers enabled from the root down as the kubelet's
/// cgroupfs driver does for `kubepods`.
///
/// Returns `(cgroup_root, containers_cgroup)`. On a hybrid cgroup tree
/// (stock WSL 2, where `/sys/fs/cgroup` is a tmpfs holding v1 mounts and
/// `cgroup2` is at `/sys/fs/cgroup/unified`), `cgroup_root` is that
/// `cgroup2` mountpoint rather than `/sys/fs/cgroup`.
fn host_cgroup(node: bool) -> io::Result<(PathBuf, PathBuf)> {
    let own = std::fs::read_to_string("/proc/self/cgroup")?;
    let rel = cgroup2_rel(&own);
    let root = cgroup2_root()?;
    if root != std::path::Path::new("/sys/fs/cgroup") {
        eprintln!("kiri-init: using cgroup v2 at {}", root.display());
    }
    if node {
        let kiri = root.join("kiri");
        containers_cgroup(&kiri);
        return Ok((root, kiri));
    }
    let own = root.join(&rel);
    let mut base = own.clone();
    while base != root && base.file_name().is_some_and(|n| n == "kiri-host") {
        base.pop();
    }
    let procs = |dir: &std::path::Path| -> Vec<String> {
        std::fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default().lines().map(str::to_owned).collect()
    };
    // Moves processes to the leaf beside the containers' cgroup.
    let to_leaf = |pids: Vec<String>| {
        let leaf = base.join("kiri-host");
        let _ = std::fs::create_dir(&leaf);
        for pid in pids {
            let _ = std::fs::write(leaf.join("cgroup.procs"), pid);
        }
    };
    let base = if base == root {
        // Only the hierarchy's true root (which has no cgroup.type) may hold
        // processes and hand out controllers; a namespace's root is not it.
        if root.join("cgroup.type").exists() {
            to_leaf(procs(&root));
        }
        root.clone()
    } else if own.is_dir() && delegated(&own, &procs(&own)) {
        if own != base.join("kiri-host") {
            to_leaf(procs(&own));
        }
        base
    } else {
        root.clone()
    };
    let kiri = base.join("kiri");
    containers_cgroup(&kiri);
    Ok((root, kiri))
}

/// Makes the cgroup containers go under, with the controllers handed down
/// to it and from it. Also when a container starts and it is gone: systemd
/// removes a stopped service's cgroups when it sees them empty, and on a
/// restart that can land after the new agent made this one, still empty
/// (Fedora 44's systemd 259 did); `kiri-host`, which holds the daemon,
/// stays, and every container start then failed with ENOENT.
pub fn containers_cgroup(kiri: &std::path::Path) {
    let _ = std::fs::create_dir(kiri);
    let Some(base) = kiri.parent() else { return };
    for c in ["+cpu", "+memory", "+pids", "+cpuset", "+io", "+hugetlb"] {
        let _ = std::fs::write(base.join("cgroup.subtree_control"), c);
        let _ = std::fs::write(kiri.join("cgroup.subtree_control"), c);
    }
}

/// Mounts `cgroup2` when none is mounted yet:
/// - An empty `/sys/fs/cgroup` (e.g. `ip netns exec` remounted a fresh `/sys`)
///   gets `cgroup2` mounted directly on `/sys/fs/cgroup`.
/// - A non-empty `/sys/fs/cgroup` (e.g. a cgroup v1 tree without
///   `/sys/fs/cgroup/unified` mounted yet) leaves the existing v1 mounts
///   untouched and mounts `cgroup2` at `/sys/fs/cgroup/unified`, falling back
///   to `/run/kiri/cgroup` if `/sys/fs/cgroup` is not writable.
fn mount_cgroup2(root: &std::path::Path) -> io::Result<PathBuf> {
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let is_empty = |p: &std::path::Path| std::fs::read_dir(p).map(|mut d| d.next().is_none());
    let try_mount = |target: &std::path::Path| -> io::Result<()> {
        let t = sys::cstr(target)?;
        mount(c"cgroup2", &t, c"cgroup2", flags, None)
    };
    match is_empty(root) {
        Ok(true) => {
            try_mount(root).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("/sys/fs/cgroup has no cgroup tree (ip netns exec remounts /sys) and mounting cgroup2 there failed: {e}"),
                )
            })?;
            return Ok(root.to_path_buf());
        }
        Ok(false) => {}
        Err(e) => {
            return Err(io::Error::new(e.kind(), format!("/sys/fs/cgroup: {e}; Kiri needs cgroup v2 mounted there")));
        }
    }
    let mut last_err = None;
    for candidate in [root.join("unified"), PathBuf::from("/run/kiri/cgroup")] {
        let _ = std::fs::create_dir_all(&candidate);
        if is_empty(&candidate).unwrap_or(false) {
            match try_mount(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(e) => last_err = Some((candidate, e)),
            }
        }
    }
    match last_err {
        Some((p, e)) => Err(io::Error::new(
            e.kind(),
            format!("Kiri needs cgroup v2; no cgroup2 mount was found and mounting cgroup2 at {} failed: {e}", p.display()),
        )),
        None => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Kiri needs cgroup v2; no cgroup2 mount was found and neither /sys/fs/cgroup/unified nor /run/kiri/cgroup was available",
        )),
    }
}

/// Whether the agent's cgroup is Kiri's own: a systemd service's (with
/// `Delegate=yes`, the whole cgroup is the service's), or one holding no
/// process but this agent and its parent, the daemon.
fn delegated(own: &std::path::Path, pids: &[String]) -> bool {
    if own.extension().is_some_and(|e| e == "service") {
        return true;
    }
    let (me, parent) = (std::process::id().to_string(), std::os::unix::process::parent_id().to_string());
    !pids.is_empty() && pids.iter().all(|p| *p == me || *p == parent)
}

/// Mounts the data disk (or a tmpfs without one), creates the layer and
/// container directories and the cgroup that all containers live under.
fn data_dirs() -> io::Result<container::Paths> {
    sys::mkdir(c"/var/lib", 0o755);
    sys::mkdir(c"/var/lib/kiri", 0o755);
    if std::path::Path::new("/dev/vda").exists() {
        match disk::prepare_before_mount(std::path::Path::new("/dev/vda")) {
            Ok(Some(note)) => eprintln!("kiri-init: data disk: {note}"),
            Ok(None) => {}
            Err(e) => eprintln!("kiri-init: preparing data disk before mount: {e}"),
        }
    }
    // noinit_itable: the disk is made with lazy inode tables; zeroing them in
    // the background would only write gigabytes of zeros to the host.
    let disk = mount(c"/dev/vda", c"/var/lib/kiri", c"ext4", libc::MS_NOATIME, Some(c"noinit_itable"));
    cleanup_boot_fs_tools();
    if let Err(ref e) = disk {
        eprintln!("kiri-init: no data disk ({e}); keeping images in memory");
        mount(c"kiri", c"/var/lib/kiri", c"tmpfs", libc::MS_NOATIME, Some(c"mode=0755"))?;
    } else {
        if let Err(e) = disk::grow() {
            eprintln!("kiri-init: ERROR growing data disk: {e}");
        }
        if let Some(kind) = sys::detect_readonly_fs(std::path::Path::new(DATA)) {
            return Err(sys::readonly_storage_error(kind));
        }
    }
    // The Mac's filesystem over virtiofs, for bind mounts.
    sys::mkdir(c"/mnt", 0o755);
    sys::mkdir(c"/mnt/mac", 0o755);
    if let Err(e) = mount(c"kiri-mac", c"/mnt/mac", c"virtiofs", libc::MS_NOATIME, None) {
        eprintln!("kiri-init: no Mac file share ({e}); bind mounts of Mac paths will fail");
    } else if let Err(e) = mac_readahead() {
        eprintln!("kiri-init: keeping the Mac file share's default read-ahead ({e})");
    }
    // An x86-64 guest (Intel Macs, WSL2) runs amd64 binaries natively.
    #[cfg(target_arch = "aarch64")]
    rosetta();
    std::fs::create_dir_all(format!("{DATA}/volumes"))?;
    let root = PathBuf::from(DATA);
    let trash = root.join(".trash");
    std::fs::create_dir_all(&trash)?;
    std::fs::set_permissions(&trash, std::fs::Permissions::from_mode(0o700))?;
    let paths = container::Paths {
        layers: root.join("layers"),
        containers: root.join("containers"),
        cgroup: PathBuf::from("/sys/fs/cgroup/kiri"),
        cgroup_root: PathBuf::from("/sys/fs/cgroup"),
        run_dir: PathBuf::from("/run/kiri"),
        record_extra_cgroups: false,
    };
    std::fs::create_dir_all(&paths.layers)?;
    std::fs::create_dir_all(&paths.containers)?;
    // Stopped containers keep their writable layers across boots; the host
    // sends `Retain` with the ones it still knows about, and the rest go.
    let _ = std::fs::create_dir(&paths.cgroup);
    // cpu, memory and pids for limits; cpuset and io so containers that
    // run their own containers (Kubernetes, Docker in Docker) find them.
    sys::write_file("/sys/fs/cgroup/cgroup.subtree_control", "+cpu +memory +pids")?;
    sys::write_file("/sys/fs/cgroup/kiri/cgroup.subtree_control", "+cpu +memory +pids")?;
    for c in ["+cpuset", "+io", "+hugetlb"] {
        let _ = sys::write_file("/sys/fs/cgroup/cgroup.subtree_control", c);
        let _ = sys::write_file("/sys/fs/cgroup/kiri/cgroup.subtree_control", c);
    }
    // Overlay lower dirs are given relative to the layer store.
    std::env::set_current_dir(&paths.layers)?;
    if disk.is_ok() {
        // On the data disk only: swap in the tmpfs fallback would be memory.
        swap::start();
        trim::start(DATA);
    }
    Ok(paths)
}

/// Batch sequential reads across virtiofs without changing cache coherence.
/// Only the Mac share's backing device is changed; Rosetta and the data disk
/// keep their own settings. Older kernels may omit this optional tuning.
fn mac_readahead() -> io::Result<()> {
    let device = std::fs::metadata("/mnt/mac")?.dev();
    let path = format!("/sys/class/bdi/{}:{}/read_ahead_kb", libc::major(device), libc::minor(device));
    sys::write_file(&path, "1024\n")
}

/// x86-64 Linux binaries through Rosetta, when the Mac shares it: amd64
/// images then run as they do on Docker Desktop and OrbStack.
#[cfg(target_arch = "aarch64")]
fn rosetta() {
    sys::mkdir(c"/run/rosetta", 0o755);
    if mount(c"rosetta", c"/run/rosetta", c"virtiofs", libc::MS_RDONLY, None).is_err() {
        return;
    }
    if let Err(e) = mount(c"binfmt_misc", c"/proc/sys/fs/binfmt_misc", c"binfmt_misc", 0, None) {
        eprintln!("kiri-init: no binfmt_misc ({e}); amd64 images will not run");
        return;
    }
    match sys::write_file("/proc/sys/fs/binfmt_misc/register", &rosetta::binfmt_line("/run/rosetta/rosetta")) {
        Ok(()) => rosetta::set_registered(),
        Err(e) => eprintln!("kiri-init: registering Rosetta: {e}"),
    }
}

fn dial_host() -> io::Result<File> {
    // The host registers its listener before the VM starts, so the first
    // attempt normally succeeds. Retry briefly in case the vsock device is
    // still being probed.
    let mut last = io::Error::from(io::ErrorKind::NotConnected);
    for attempt in 0..200 {
        match transport::dial(HOST_PORT) {
            Ok(sock) => return Ok(File::from(sock)),
            Err(e) => last = e,
        }
        if attempt > 0 && attempt % 50 == 0 {
            eprintln!("kiri-init: still dialing host: {last}");
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    Err(io::Error::new(last.kind(), format!("dial host: {last}")))
}

/// MemTotal, MemAvailable and (when the kernel reports them) Balloon and
/// Committed_AS in KiB.
fn meminfo_full() -> (u64, u64, Option<u64>, Option<u64>) {
    let Ok(s) = std::fs::read_to_string("/proc/meminfo") else { return (0, 0, None, None) };
    let (total, avail, balloon, committed) = parse_meminfo(&s);
    // Older kernels without `Balloon:` in /proc/meminfo still expose
    // balloon_inflate / balloon_deflate in /proc/vmstat inside the VM.
    let balloon = balloon.or_else(|| (std::process::id() == 1).then(vmstat_balloon_kib).flatten());
    (total, avail, balloon, committed)
}

fn parse_meminfo(s: &str) -> (u64, u64, Option<u64>, Option<u64>) {
    let field = |name: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
    };
    (
        field("MemTotal:").unwrap_or(0),
        field("MemAvailable:").unwrap_or(0),
        field("Balloon:"),
        field("Committed_AS:"),
    )
}

fn vmstat_balloon_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/vmstat").ok()?;
    // SAFETY: sysconf takes no pointers.
    let page_kib = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64) >> 10;
    parse_vmstat_balloon_kib(&s, page_kib)
}

fn parse_vmstat_balloon_kib(s: &str, page_kib: u64) -> Option<u64> {
    let mut inflate = None;
    let mut deflate = None;
    for line in s.lines() {
        if let Some(v) = line.strip_prefix("balloon_inflate ") {
            inflate = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("balloon_deflate ") {
            deflate = v.trim().parse::<u64>().ok();
        }
    }
    Some(inflate?.saturating_sub(deflate?).saturating_mul(page_kib))
}

/// MemTotal and MemAvailable in KiB.
fn meminfo() -> (u64, u64) {
    let (total, avail, _, _) = meminfo_full();
    (total, avail)
}

fn power_off() -> ! {
    if std::process::id() == 1 && !transport::is_host_process() {
        rmtree::stop_trash_reaper();
        // Reap any remaining children (`kiri-trim`, stopped container helpers),
        // release PID 1's `/var/lib/kiri/layers` cwd, disable swap, and unmount
        // `/var/lib/kiri` cleanly so ext4 records `EXT4_VALID_FS` (#1118).
        // SAFETY: PID 1 `kill(-1, SIGKILL)` targets every other process in the
        // VM; all path pointers below are valid NUL-terminated constants.
        unsafe {
            libc::kill(-1, libc::SIGKILL);
            for _ in 0..500 {
                let r = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG);
                if r > 0 {
                    continue;
                }
                if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            libc::chdir(c"/".as_ptr());
            swap::stop();
            libc::sync();
            if libc::umount2(c"/var/lib/kiri".as_ptr(), 0) != 0 {
                libc::mount(
                    std::ptr::null(),
                    c"/var/lib/kiri".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT | libc::MS_RDONLY,
                    std::ptr::null(),
                );
                libc::sync();
            }
        }
    }
    // SAFETY: sync and reboot take no pointers.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    // reboot only returns on failure; PID 1 must never exit.
    loop {
        // SAFETY: pause takes no arguments.
        unsafe { libc::pause() };
    }
}

#[cfg(test)]
mod take_over_tests {
    /// The agent that took the lock is gone but something it left (here a
    /// child that inherited the locked descriptor and only waits) still
    /// holds it: the leftovers are stopped once and the lock is taken,
    /// where every new agent used to give up after 8 s.
    #[test]
    fn a_lock_held_by_what_a_dead_agent_left_is_taken_over() {
        use std::os::fd::AsRawFd;
        let root = std::env::temp_dir().join(format!("kiri-take-over-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // The old agent: a process that has exited.
        let mut dead = std::process::Command::new("true").spawn().unwrap();
        let old = dead.id();
        dead.wait().unwrap();
        let lock = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(root.join("agent.lock")).unwrap();
        std::io::Write::write_all(&mut &lock, format!("{old}\n").as_bytes()).unwrap();
        // SAFETY: flock on a descriptor we own.
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        // SAFETY: the child only waits to be killed.
        let left = unsafe { libc::fork() };
        if left == 0 {
            loop {
                // SAFETY: plain pause in the child.
                unsafe { libc::pause() };
            }
        }
        drop(lock);
        let swept = std::cell::Cell::new(0);
        let t = std::time::Instant::now();
        super::take_over(&root, || {
            swept.set(swept.get() + 1);
            // SAFETY: killing and reaping the child forked above.
            unsafe {
                libc::kill(left, libc::SIGKILL);
                libc::waitpid(left, std::ptr::null_mut(), 0);
            }
        })
        .unwrap();
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "took {:?}", t.elapsed());
        assert_eq!(swept.get(), 1);
        let text = std::fs::read_to_string(root.join("agent.lock")).unwrap();
        assert_eq!(text.trim(), std::process::id().to_string());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod meminfo_tests {
    #[test]
    fn meminfo_reads_balloon_and_committed_as_when_present() {
        let with = "MemTotal:       24656160 kB\nMemFree:        24297640 kB\nMemAvailable:   24122580 kB\nCommitLimit:    12328080 kB\nCommitted_AS:    2097152 kB\nBalloon:          262144 kB\n";
        assert_eq!(super::parse_meminfo(with), (24_656_160, 24_122_580, Some(262_144), Some(2_097_152)));
        let zero = "MemTotal:       8211244 kB\nMemAvailable:   8000000 kB\nCommitted_AS:         0 kB\nBalloon:              0 kB\n";
        assert_eq!(super::parse_meminfo(zero), (8_211_244, 8_000_000, Some(0), Some(0)));
        let only_committed = "MemTotal:       8211244 kB\nMemAvailable:   8000000 kB\nCommitted_AS:   2148352 kB\n";
        assert_eq!(super::parse_meminfo(only_committed), (8_211_244, 8_000_000, None, Some(2_148_352)));
        let without = "MemTotal:       8211244 kB\nMemAvailable:   8000000 kB\n";
        assert_eq!(super::parse_meminfo(without), (8_211_244, 8_000_000, None, None));
    }

    #[test]
    fn vmstat_balloon_fallback_computes_net_kib() {
        let vmstat = "nr_free_pages 100\nballoon_inflate 262144\nballoon_deflate 65536\n";
        assert_eq!(super::parse_vmstat_balloon_kib(vmstat, 4), Some(196_608 * 4));
        assert_eq!(super::parse_vmstat_balloon_kib("balloon_inflate 10\nballoon_deflate 20\n", 4), Some(0));
        assert_eq!(super::parse_vmstat_balloon_kib("nr_free_pages 100\n", 4), None);
    }
}

#[cfg(test)]
mod cgroup_discovery_tests {
    use std::path::{Path, PathBuf};

    #[test]
    fn stock_wsl2_hybrid_mountinfo_picks_unified() {
        let mountinfo = "\
28 24 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=755
29 28 0:27 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate
30 28 0:28 / /sys/fs/cgroup/cpuset rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,cpuset
31 28 0:29 / /sys/fs/cgroup/cpu rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,cpu
32 28 0:30 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,memory
33 28 0:31 / /sys/fs/cgroup/pids rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,pids
";
        assert_eq!(super::cgroup2_mounts(mountinfo), vec![PathBuf::from("/sys/fs/cgroup/unified")]);
    }

    #[test]
    fn overmounted_cgroup2_at_root_is_skipped_for_unified() {
        // Simulates tmpfs stacked over an earlier /sys/fs/cgroup cgroup2 mount
        // (as happens in a mount namespace or hybrid remount): only the active
        // topmost mount per path counts.
        let mountinfo = "\
37 27 0:32 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:10 - cgroup2 cgroup2 rw,nsdelegate
200 37 0:60 / /sys/fs/cgroup rw,relatime - tmpfs tmpfs rw,mode=755
201 200 0:32 / /sys/fs/cgroup/unified rw,relatime - cgroup2 cgroup2 rw,nsdelegate
";
        assert_eq!(super::cgroup2_mounts(mountinfo), vec![PathBuf::from("/sys/fs/cgroup/unified")]);
    }

    #[test]
    fn pure_v2_mount_is_preferred_over_secondary_mounts() {
        let mountinfo = "\
37 27 0:32 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate
90 27 0:32 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate
91 27 0:32 / /run/kiri/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw
";
        assert_eq!(
            super::cgroup2_mounts(mountinfo),
            vec![
                PathBuf::from("/sys/fs/cgroup"),
                PathBuf::from("/sys/fs/cgroup/unified"),
                PathBuf::from("/run/kiri/cgroup"),
            ]
        );
    }

    #[test]
    fn readonly_and_container_cgroup2_mounts_are_ignored() {
        let mountinfo = "\
40 28 0:27 / /sys/fs/cgroup/unified ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw
41 28 0:27 / /sys/fs/cgroup/other rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 ro
42 28 0:27 / /var/lib/kiri/containers/abc/rootfs/sys/fs/cgroup rw - cgroup2 cgroup2 rw
43 28 0:27 / /run/kiri/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw
";
        assert_eq!(super::cgroup2_mounts(mountinfo), vec![PathBuf::from("/run/kiri/cgroup")]);
    }

    #[test]
    fn mountinfo_octal_escapes_are_decoded() {
        assert_eq!(super::unescape_mount_path(r"/mnt/my\040dir\134sub"), r"/mnt/my dir\sub");
    }

    #[test]
    fn cgroup2_rel_parses_hybrid_proc_cgroup() {
        let wsl_root = "15:name=systemd:/\n2:memory:/\n1:cpuset:/\n0::/\n";
        assert_eq!(super::cgroup2_rel(wsl_root), "");
        let systemd_hybrid = "12:memory:/system.slice/kiri.service\n0::/system.slice/kiri.service\n";
        assert_eq!(super::cgroup2_rel(systemd_hybrid), "system.slice/kiri.service");
    }

    #[test]
    fn delegated_requires_non_empty_pids_for_non_service_cgroup() {
        assert!(!super::delegated(Path::new("/sys/fs/cgroup/unified/init.scope"), &[]));
        assert!(super::delegated(Path::new("/sys/fs/cgroup/unified/system.slice/kiri.service"), &[]));
        assert!(super::delegated(Path::new("/sys/fs/cgroup/unified/custom"), &[std::process::id().to_string()]));
    }

    #[test]
    fn is_mounted_at_finds_exact_mountpoint() {
        let mountinfo = "\
28 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
55 28 8:2 /kiri/agent /var/lib/kiri rw,relatime - ext4 /dev/sdb1 rw
56 28 8:2 /sub /var/lib/kiri/volumes/x rw,relatime - ext4 /dev/sdb1 rw
";
        assert!(super::is_mounted_at(mountinfo, Path::new("/var/lib/kiri")));
        assert!(!super::is_mounted_at(mountinfo, Path::new("/var/lib")));
        assert!(!super::is_mounted_at(mountinfo, Path::new("/media/ssd")));
    }

    #[test]
    fn is_file_locked_detects_held_flock_without_creating_missing_file() {
        use std::os::fd::AsRawFd;
        let dir = std::env::temp_dir().join(format!("kiri-lock-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join("agent.lock");
        assert!(!super::is_file_locked(&lock_path));
        assert!(!lock_path.exists(), "missing lock file must not be created");

        let holder = std::fs::File::create(&lock_path).unwrap();
        assert!(!super::is_file_locked(&lock_path));
        assert_eq!(unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        assert!(super::is_file_locked(&lock_path));
        drop(holder);
        assert!(!super::is_file_locked(&lock_path));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod panic_hook_tests {
    #[test]
    fn formats_panic_location_and_payload_into_stack_buffer() {
        let mut buf = [0u8; super::PANIC_BUF_LEN];
        assert_eq!(
            super::format_panic_message(&mut buf, Some(("crates/kiri-init/src/linux/agent.rs", 42)), Some("boom")),
            b"kiri-init: panic at crates/kiri-init/src/linux/agent.rs:42: boom\n"
        );
        assert_eq!(
            super::format_panic_message(&mut buf, None, Some("oops")),
            b"kiri-init: panic at <unknown location>: oops\n"
        );
        assert_eq!(
            super::format_panic_message(&mut buf, Some(("mod.rs", 7)), None),
            b"kiri-init: panic at mod.rs:7: a panic payload that is not a string\n"
        );

        // Oversized messages truncate cleanly inside the fixed stack buffer
        // with a trailing newline and valid UTF-8.
        let long = "x".repeat(super::PANIC_BUF_LEN * 2);
        let out = super::format_panic_message(&mut buf, Some(("a.rs", 1)), Some(&long));
        assert_eq!(out.len(), super::PANIC_BUF_LEN);
        assert!(out.ends_with(b"\n"));
        assert!(std::str::from_utf8(out).is_ok());

        let mut small = [0u8; 34];
        // "kiri-init: panic at a.rs:1: " is 28 bytes; "éééé" has 2-byte UTF-8 chars.
        let out = super::format_panic_message(&mut small, Some(("a.rs", 1)), Some("éééé"));
        assert!(out.ends_with(b"\n"));
        let text = std::str::from_utf8(out).expect("truncated output must stay valid UTF-8");
        assert!(text.starts_with("kiri-init: panic at a.rs:1: "));

        let mut empty = [];
        assert_eq!(super::format_panic_message(&mut empty, Some(("a.rs", 1)), Some("x")), b"");
    }
}

#[cfg(test)]
mod store_id_tests {
    #[test]
    fn store_id_is_created_with_valid_32_hex_and_persists_across_restarts() {
        let dir = std::env::temp_dir().join(format!("kiri-store-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let id1 = super::ensure_store_id(&dir).unwrap();
        assert_eq!(id1.len(), 32);
        assert!(id1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "unexpected chars in {id1}");
        assert_eq!(std::fs::read_to_string(dir.join(".store-id")).unwrap(), id1);

        // No temporary files left beside `.store-id`.
        let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(entries, vec![std::ffi::OsString::from(".store-id")]);

        // Subsequent restarts return the exact same `.store-id`.
        let id2 = super::ensure_store_id(&dir).unwrap();
        assert_eq!(id2, id1);

        // Corrupt `.store-id` is replaced atomically with a valid fresh ID.
        std::fs::write(dir.join(".store-id"), b"corrupt-id\n").unwrap();
        let id3 = super::ensure_store_id(&dir).unwrap();
        assert_ne!(id3, id1);
        assert!(super::is_valid_store_id(&id3));
        assert_eq!(std::fs::read_to_string(dir.join(".store-id")).unwrap(), id3);

        // A pre-existing symlink is replaced without overwriting its target.
        let outside = std::env::temp_dir().join(format!("kiri-store-id-outside-{}", std::process::id()));
        std::fs::write(&outside, b"untouched").unwrap();
        std::fs::remove_file(dir.join(".store-id")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(".store-id")).unwrap();
        let id4 = super::ensure_store_id(&dir).unwrap();
        assert!(super::is_valid_store_id(&id4));
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "untouched");
        assert!(!std::fs::symlink_metadata(dir.join(".store-id")).unwrap().file_type().is_symlink());

        // Encodes cleanly into Hello on protocol 15.
        let mut buf = Vec::new();
        kiri_proto::Msg::Hello(kiri_proto::Hello {
            protocol: kiri_proto::PROTOCOL,
            init_start_ns: 1,
            ready_ns: 2,
            mem_total_kib: 3,
            mem_available_kib: 4,
            store_id: &id4,
        })
        .encode(&mut buf);
        let Ok(kiri_proto::Msg::Hello(decoded)) = kiri_proto::decode(&buf) else { panic!() };
        assert_eq!(decoded.store_id, id4);

        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod node_arg_tests {
    use std::ffi::OsString;

    fn args(a: &[&str]) -> impl Iterator<Item = OsString> {
        a.iter().map(OsString::from).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn only_node_or_keeper_is_taken_and_anything_else_is_refused() {
        assert_eq!(super::parse_args(args(&[])).unwrap(), super::InitMode::Default);
        assert_eq!(super::parse_args(args(&["--node"])).unwrap(), super::InitMode::Node);
        let valid_pod = "a".repeat(64);
        assert_eq!(
            super::parse_args(args(&["--keeper", &valid_pod])).unwrap(),
            super::InitMode::Keeper { pod_id: valid_pod.clone() }
        );
        for bad in [
            &["--nodes"][..],
            &["node"],
            &["--node", "--debug"],
            &["--node", "--keeper", &valid_pod],
            &["--keeper"],
            &["--keeper", "not-64-hex"],
            &["--keeper", &valid_pod, "extra"],
            &[""],
        ] {
            assert!(super::parse_args(args(bad)).is_err(), "{bad:?} taken");
        }
    }
}

#[cfg(test)]
mod cgroup_parent_tests {
    use std::path::PathBuf;

    #[test]
    fn ensure_cgroup_parent_creates_chain_and_rejects_symlinks_or_bad_paths() {
        let root = std::env::temp_dir().join(format!("kiri-cg-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let created = super::ensure_cgroup_parent(&root, "/kubepods/burstable/pod-1").unwrap();
        assert_eq!(created, root.join("kubepods/burstable/pod-1"));
        assert!(created.is_dir());

        // Idempotent when called a second time.
        let again = super::ensure_cgroup_parent(&root, "/kubepods//burstable/pod-1/").unwrap();
        assert_eq!(again, created);

        // Rejects invalid paths.
        for bad in ["", "/", "relative", "/kubepods/../etc", "/kubepods/./p"] {
            assert!(super::ensure_cgroup_parent(&root, bad).is_err(), "{bad:?}");
        }

        // Rejects symlinks anywhere along the parent chain.
        let outside = std::env::temp_dir().join(format!("kiri-cg-outside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sneaky")).unwrap();
        assert!(super::ensure_cgroup_parent(&root, "/sneaky/pod").is_err());

        // Records unique extra cgroups in agent.cgroups (mode 0600).
        let cg1 = PathBuf::from("/sys/fs/cgroup/kubepods/pod-1/c1");
        let cg2 = PathBuf::from("/sys/fs/cgroup/kiri-pods/p2");
        super::record_extra_cgroup(&root, &cg1);
        super::record_extra_cgroup(&root, &cg1);
        super::record_extra_cgroup(&root, &cg2);
        let text = std::fs::read_to_string(root.join("agent.cgroups")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines, ["/sys/fs/cgroup/kubepods/pod-1/c1", "/sys/fs/cgroup/kiri-pods/p2"]);

        let _ = std::fs::remove_dir_all(&outside);
        let _ = std::fs::remove_dir_all(&root);
    }
}

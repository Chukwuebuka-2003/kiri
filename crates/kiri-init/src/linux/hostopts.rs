//! HostConfig settings applied when a container starts, from the `opts`
//! lines of `Run` and `Exec`: resource limits (`--ulimit`), sysctls,
//! devices and device rules, supplementary groups (`--group-add`), and the
//! AppArmor profile on a Linux host that has AppArmor. The
//! daemon has checked them already; this side refuses anything malformed
//! rather than trusting it.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use kiri_proto::StrList;

use super::devices::{self, Rule};
use super::sys;

/// Which namespace a sysctl is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ns {
    Net,
    Ipc,
    Uts,
}

#[derive(Debug)]
pub struct Sysctl {
    pub ns: Ns,
    /// Relative to /proc/sys.
    pub path: String,
    pub value: String,
}

#[derive(Debug)]
pub struct Device {
    pub host: String,
    pub container: String,
    pub perms: String,
}

/// A device node to make in the container, worked out before clone.
#[derive(Debug)]
pub struct Node {
    /// Relative to the container root.
    pub target: CString,
    /// File type and permission bits, as on the host's node.
    pub mode: libc::mode_t,
    pub major: u32,
    pub minor: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Container IPC namespace mode (`--ipc`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum IpcMode {
    #[default]
    Private,
    Shareable,
    Host,
    None,
    Container(String),
}

/// Supplementary group resolution policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GroupsPolicy {
    /// Docker default: merge `/etc/group` entries unless the user string
    /// explicitly specifies `:group`.
    #[default]
    Docker,
    /// Kubernetes CRI `Merge`: always merge `/etc/group` memberships for the
    /// user's UID in addition to the primary GID and explicit `GroupAdd`.
    Merge,
    /// Kubernetes CRI `Strict`: never merge `/etc/group` memberships; keep
    /// only the primary GID and explicit `GroupAdd`.
    Strict,
}

/// One Linux user-namespace UID or GID mapping (`<container_id> <host_id> <length>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMap {
    pub container_id: u32,
    pub host_id: u32,
    pub length: u32,
}

#[derive(Debug, Default)]
pub struct HostOpts {
    /// (RLIMIT_* resource, soft, hard); u64::MAX is unlimited.
    pub rlimits: Vec<(u32, u64, u64)>,
    pub sysctls: Vec<Sysctl>,
    pub devices: Vec<Device>,
    pub rules: Vec<Rule>,
    /// `--group-add`: names (looked up in the container's /etc/group) or ids.
    pub groups: Vec<String>,
    /// Supplementary group resolution policy (`Docker`, CRI `Merge`, or CRI `Strict`).
    pub groups_policy: GroupsPolicy,
    /// `MaskedPaths` and `ReadonlyPaths` when the API set them; `None` keeps
    /// the default (Docker's lists, or nothing for a privileged container).
    pub masked: Option<Vec<CString>>,
    pub readonly: Option<Vec<CString>>,
    /// `--cgroupns host`: share the agent's cgroup namespace instead of
    /// unsharing one rooted at the container's cgroup.
    pub cgroupns_host: bool,
    /// `--ipc`: `Private` by default.
    pub ipc: IpcMode,
    /// `--uts host`: share the agent's UTS namespace instead of unsharing one.
    pub uts_host: bool,
    /// Timer slack (`timerslack_ns`, in nanoseconds) applied to the container's
    /// init process so high-frequency background pollers coalesce cleanly (#989).
    pub timer_slack_ns: Option<u64>,
    /// Keep `/dev/loopN` and `/dev/loopNpM` block nodes in the machine's `/dev`
    /// tmpfs synced with `/sys/class/block` on kernel uevents (#977).
    pub devsync_loop: bool,
    /// The AppArmor profile the process runs under (see `apparmor`); none
    /// leaves it as the agent is.
    pub apparmor: Option<String>,
    /// SELinux process execution label (`system_u:system_r:container_t:s0:cX,cY`).
    pub selinux: Option<String>,
    /// SELinux private mount label (`system_u:object_r:container_file_t:s0:cX,cY`).
    pub selinux_mount: Option<String>,
    /// SELinux shared file label (`system_u:object_r:container_file_t:s0`).
    pub selinux_shared: Option<String>,
    /// Absolute cgroupfs parent path beneath `/sys/fs/cgroup` (Piece 3f-1b).
    pub cgroup_parent: Option<String>,
    /// Keeper-side CRI log target `(root_path, root_dev, root_ino, rel_path)`
    /// resolved once by the daemon at container start (Pieces 3l-1, 3l-2).
    pub cri_log: Option<CriLogSpec>,
    /// Explicit `oom_score_adj` written to `/proc/<pid>/oom_score_adj`
    /// (`-1000..=1000`, Piece 3f-2). Required so CRI containers do not inherit
    /// a keeper's `-999` score.
    pub oom_score_adj: Option<i32>,
    /// Additional allowlisted cgroup v2 unified control files (`memory.oom.group`,
    /// `memory.min`, `memory.low`, `memory.high`, `memory.swap.max`, `cpu.weight`).
    pub cgroup_unified: Vec<(String, String)>,
    /// User-namespace UID/GID mappings for Kubernetes `hostUsers: false` pods.
    pub userns_uids: Vec<IdMap>,
    pub userns_gids: Vec<IdMap>,
    /// Join the pod holder's user namespace (resolved via `net.uts_join_pid`)
    /// instead of creating a new user namespace.
    pub userns_join: bool,
}

impl HostOpts {
    /// Returns the host `(uid, gid)` mapped to container `0:0` when a valid
    /// user-namespace mapping is configured.
    pub fn mapped_root(&self) -> Option<(u32, u32)> {
        let uid0 = self.userns_uids.iter().find_map(|m| {
            (m.container_id == 0 && m.length > 0).then_some(m.host_id)
        })?;
        let gid0 = self.userns_gids.iter().find_map(|m| {
            (m.container_id == 0 && m.length > 0).then_some(m.host_id)
        })?;
        Some((uid0, gid0))
    }

    /// Formats `/proc/<pid>/uid_map` or `gid_map` contents.
    pub fn format_id_map(maps: &[IdMap]) -> String {
        let mut out = String::new();
        for m in maps {
            out.push_str(&format!("{} {} {}\n", m.container_id, m.host_id, m.length));
        }
        out
    }
}

/// Validated CRI log file specification passed in `RunSpec.opts` as
/// `cri_log\t<root>\t<dev>\t<ino>\t<rel>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriLogSpec {
    pub root: String,
    pub dev: u64,
    pub ino: u64,
    pub rel: String,
}

fn bad(line: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("bad host option {line:?}"))
}

pub fn parse(list: StrList<'_>) -> io::Result<HostOpts> {
    let mut o = HostOpts::default();
    for line in list.iter() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["rlimit", res, soft, hard] => {
                let n = |s: &str| s.parse::<u64>().map_err(|_| bad(line));
                let res: u32 = res.parse().map_err(|_| bad(line))?;
                if res > 15 {
                    return Err(bad(line));
                }
                o.rlimits.push((res, n(soft)?, n(hard)?));
            }
            ["sysctl", ns, path, value] => {
                let ns = match *ns {
                    "net" => Ns::Net,
                    "ipc" => Ns::Ipc,
                    "uts" => Ns::Uts,
                    _ => return Err(bad(line)),
                };
                let first = path.split('/').next().unwrap_or("");
                let allowed = match ns {
                    Ns::Net => first == "net",
                    Ns::Ipc => (first == "kernel" && path.split('/').count() == 2) || path.starts_with("fs/mqueue/"),
                    Ns::Uts => *path == "kernel/domainname",
                };
                if !allowed || path.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
                    return Err(bad(line));
                }
                o.sysctls.push(Sysctl { ns, path: (*path).to_owned(), value: (*value).to_owned() });
            }
            ["device", host, container, perms] => {
                for p in [host, container] {
                    if !p.starts_with('/') || p.split('/').any(|c| c == "..") {
                        return Err(bad(line));
                    }
                }
                devices::access_bits(perms).ok_or_else(|| bad(line))?;
                o.devices.push(Device { host: (*host).to_owned(), container: (*container).to_owned(), perms: (*perms).to_owned() });
            }
            ["devrule", kind, major, minor, perms] => o.rules.push(devices::parse_rule(kind, major, minor, perms).ok_or_else(|| bad(line))?),
            ["group", g] if !g.is_empty() => o.groups.push((*g).to_owned()),
            [kind @ ("masked" | "readonly"), paths @ ..] => {
                let paths = paths
                    .iter()
                    .map(|p| {
                        if p.starts_with('/') && !p.split('/').any(|c| c == "..") {
                            CString::new(*p).map_err(|_| bad(line))
                        } else {
                            Err(bad(line))
                        }
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                *(if *kind == "masked" { &mut o.masked } else { &mut o.readonly }) = Some(paths);
            }
            ["cgroupns", "host"] => o.cgroupns_host = true,
            ["ipc", "private"] => o.ipc = IpcMode::Private,
            ["ipc", "shareable"] => o.ipc = IpcMode::Shareable,
            ["ipc", "host"] => o.ipc = IpcMode::Host,
            ["ipc", "none"] => o.ipc = IpcMode::None,
            ["ipc", "container", id] if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') => {
                o.ipc = IpcMode::Container((*id).to_owned());
            }
            ["uts", "host"] => o.uts_host = true,
            ["timerslack", ns] => {
                let ns: u64 = ns.parse().map_err(|_| bad(line))?;
                if ns == 0 || ns > 1_000_000_000 {
                    return Err(bad(line));
                }
                o.timer_slack_ns = Some(ns);
            }
            ["devsync", "loop"] => o.devsync_loop = true,
            ["apparmor", p] if valid_profile(p) => o.apparmor = Some((*p).to_owned()),
            ["selinux", c] if super::selinux::valid_context(c) => o.selinux = Some((*c).to_owned()),
            ["selinux-mount", c] if super::selinux::valid_context(c) => o.selinux_mount = Some((*c).to_owned()),
            ["selinux-shared", c] if super::selinux::valid_context(c) => o.selinux_shared = Some((*c).to_owned()),
            ["cgroup_parent", p] => {
                let norm = validate_cgroup_parent(p).ok_or_else(|| bad(line))?;
                o.cgroup_parent = Some(norm);
            }
            ["cri_log", root, dev, ino, rel] => {
                if !root.starts_with('/')
                    || root.contains('\0')
                    || rel.is_empty()
                    || rel.starts_with('/')
                    || rel.contains('\0')
                    || rel.split('/').any(|c| c.is_empty() || c == "." || c == "..")
                {
                    return Err(bad(line));
                }
                let dev: u64 = dev.parse().map_err(|_| bad(line))?;
                let ino: u64 = ino.parse().map_err(|_| bad(line))?;
                o.cri_log = Some(CriLogSpec { root: (*root).to_owned(), dev, ino, rel: (*rel).to_owned() });
            }
            ["oom_score_adj", val] => {
                let adj: i32 = val.parse().map_err(|_| bad(line))?;
                if !(-1000..=1000).contains(&adj) {
                    return Err(bad(line));
                }
                o.oom_score_adj = Some(adj);
            }
            ["groups_policy", "merge"] => o.groups_policy = GroupsPolicy::Merge,
            ["groups_policy", "strict"] => o.groups_policy = GroupsPolicy::Strict,
            ["userns_join", "1"] => o.userns_join = true,
            ["userns_uid", c, h, l] | ["userns_gid", c, h, l] => {
                let is_uid = line.starts_with("userns_uid\t");
                let (Some(cid), Some(hid), Some(len)) = (parse_strict_id(c), parse_strict_id(h), parse_strict_id(l)) else {
                    return Err(bad(line));
                };
                if len == 0 || cid.checked_add(len).is_none() || hid.checked_add(len).is_none() {
                    return Err(bad(line));
                }
                let entry = IdMap { container_id: cid, host_id: hid, length: len };
                let list = if is_uid { &mut o.userns_uids } else { &mut o.userns_gids };
                if list.len() >= 340 {
                    return Err(bad(line));
                }
                list.push(entry);
            }
            ["cgroup_unified", key, val] => {
                let ok = is_allowed_unified(key, val);
                if !ok {
                    return Err(bad(line));
                }
                o.cgroup_unified.push(((*key).to_owned(), (*val).to_owned()));
            }
            _ => return Err(bad(line)),
        }
    }
    Ok(o)
}

/// Validates and normalizes an absolute cgroup parent path beneath `/sys/fs/cgroup`.
pub fn validate_cgroup_parent(raw: &str) -> Option<String> {
    if !raw.starts_with('/') || raw.len() > 512 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut segs = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return None;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        return None;
    }
    Some(format!("/{}", segs.join("/")))
}

/// A profile name the kernel can be asked for: printable, no spaces (the
/// request is `exec <name>`), not empty.
fn valid_profile(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && name.bytes().all(|b| b.is_ascii_graphic())
}

/// Docker's error for a device it cannot add.
fn gather_error(path: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("error gathering device information while adding custom device {path:?}: {e}"))
}

/// Returns `"kvm_intel"` or `"kvm_amd"` when `/proc/cpuinfo` `flags` advertises
/// `vmx` or `svm`, so `--device /dev/kvm` on WSL 2 or a Linux host without
/// `udev` autoloads the CPU's KVM module when `/dev/kvm` is not yet created (#1163).
fn kvm_module_for_cpuinfo(cpuinfo: &str) -> Option<&'static str> {
    for line in cpuinfo.lines() {
        let Some((key, val)) = line.split_once(':') else { continue };
        if key.trim() != "flags" {
            continue;
        }
        for flag in val.split_ascii_whitespace() {
            if flag == "vmx" {
                return Some("kvm_intel");
            }
            if flag == "svm" {
                return Some("kvm_amd");
            }
        }
    }
    None
}

/// Validates a Linux cgroup v2 `cpuset.cpus` or `cpuset.mems` list such as
/// `"0"`, `"0-3"`, or `"0,2-3"`.
pub fn valid_cpuset(val: &str) -> bool {
    if val.is_empty() || val.len() > 256 {
        return false;
    }
    for part in val.split(',') {
        if part.is_empty() {
            return false;
        }
        if let Some((a, b)) = part.split_once('-') {
            if a.is_empty()
                || b.is_empty()
                || !a.bytes().all(|c| c.is_ascii_digit())
                || !b.bytes().all(|c| c.is_ascii_digit())
            {
                return false;
            }
            let (Ok(start), Ok(end)) = (a.parse::<u32>(), b.parse::<u32>()) else {
                return false;
            };
            if start > end {
                return false;
            }
        } else {
            if !part.bytes().all(|c| c.is_ascii_digit()) || part.parse::<u32>().is_err() {
                return false;
            }
        }
    }
    true
}

/// Validates a cgroup v2 `hugetlb.<page_size>.max` key (e.g. `hugetlb.2MB.max`,
/// `hugetlb.1GB.max`, `hugetlb.64KB.max`).
pub fn valid_hugetlb_key(key: &str) -> bool {
    let Some(size) = key.strip_prefix("hugetlb.").and_then(|rest| rest.strip_suffix(".max")) else {
        return false;
    };
    if size.is_empty() || size.len() > 16 {
        return false;
    }
    let Some(digits) = size
        .strip_suffix("KB")
        .or_else(|| size.strip_suffix("MB"))
        .or_else(|| size.strip_suffix("GB"))
    else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u32>().is_ok_and(|n| n > 0)
}

/// Whether a cgroup v2 unified `(key, val)` pair is allowlisted and valid.
pub fn is_allowed_unified(key: &str, val: &str) -> bool {
    match key {
        "memory.oom.group" => matches!(val, "0" | "1"),
        "memory.min" | "memory.low" | "memory.high" | "memory.swap.max" => val == "max" || val.parse::<u64>().is_ok(),
        "cpu.weight" => val.parse::<u64>().is_ok_and(|w| (1..=10_000).contains(&w)),
        "cpuset.cpus" | "cpuset.mems" => valid_cpuset(val),
        k if valid_hugetlb_key(k) => val == "max" || val.parse::<u64>().is_ok(),
        _ => false,
    }
}

/// Strict Linux UID/GID parser for `/etc/passwd` and `/etc/group` columns:
/// ASCII digits only, strictly `< u32::MAX` (rejects `+0`, `-1`, `u32::MAX`).
pub(super) fn parse_strict_id(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().filter(|&v| v < u32::MAX)
}

/// The nodes `--device` asks for and the rules that let the container use
/// them. When `privileged` is false, directories, symlinks escaping `/dev` (or
/// `/var/lib/kubelet` for CSI raw block volumes), paths outside those roots,
/// and direct `/dev/` block devices are refused so unprivileged containers
/// cannot escalate into host disks or `/dev/` walks.
pub fn resolve_devices(opts: &HostOpts, privileged: bool) -> io::Result<(Vec<Node>, Vec<Rule>)> {
    let mut nodes = Vec::new();
    let mut rules = opts.rules.clone();
    for d in &opts.devices {
        let access = devices::access_bits(&d.perms).ok_or_else(|| gather_error(&d.host, "invalid device permissions"))?;
        let mut kubelet_csi_device = false;
        if !privileged {
            let cp = Path::new(&d.container);
            if !d.container.starts_with("/dev/") || d.container == "/dev/" || cp.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                return Err(gather_error(&d.container, "unprivileged container device path must be under /dev"));
            }
            let hp = Path::new(&d.host);
            let has_parent = hp.components().any(|c| matches!(c, std::path::Component::ParentDir));
            if d.host.starts_with("/dev/") && d.host != "/dev/" && !has_parent {
                if let Ok(canon) = fs::canonicalize(hp) {
                    if !canon.starts_with("/dev/") {
                        return Err(gather_error(&d.host, "device symlink escapes /dev"));
                    }
                }
            } else if d.host.starts_with("/var/lib/kubelet/") && d.host != "/var/lib/kubelet/" && !has_parent {
                // CSI raw block volume (`volumeDevices`) prepared by root kubelet:
                // verify the canonical target stays strictly inside `/var/lib/kubelet`
                // so a symlink cannot escape to `/dev/vda` or another host disk.
                let base = fs::canonicalize("/var/lib/kubelet")
                    .map_err(|e| gather_error(&d.host, errno_text(&e)))?;
                let canon = fs::canonicalize(hp)
                    .map_err(|e| gather_error(&d.host, errno_text(&e)))?;
                if !canon.starts_with(&base) || canon == base {
                    return Err(gather_error(&d.host, "device symlink escapes /var/lib/kubelet"));
                }
                kubelet_csi_device = true;
            } else {
                return Err(gather_error(&d.host, "unprivileged device path must be under /dev"));
            }
        }
        if d.host == "/dev/kvm"
            && fs::metadata(&d.host).is_err()
            && let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo")
            && let Some(module) = kvm_module_for_cpuinfo(&cpuinfo)
        {
            let _ = super::firewall::try_modprobe(module);
        }
        let meta = fs::metadata(&d.host).map_err(|e| gather_error(&d.host, errno_text(&e)))?;
        let mut found = Vec::new();
        if meta.is_dir() {
            if !privileged {
                return Err(gather_error(&d.host, "device directory passthrough requires a privileged container"));
            }
            walk(Path::new(&d.host), Path::new(&d.container), &mut found)?;
        } else if meta.file_type().is_char_device() || meta.file_type().is_block_device() {
            if !privileged && meta.file_type().is_block_device() {
                if !(kubelet_csi_device && meta.uid() == 0) {
                    return Err(gather_error(&d.host, "block device passthrough requires a privileged container"));
                }
            }
            found.push((d.container.clone(), meta));
        } else {
            return Err(gather_error(&d.host, "not a device node"));
        }
        for (target, m) in found {
            if !privileged && m.file_type().is_block_device() && !(kubelet_csi_device && m.uid() == 0) {
                return Err(gather_error(&d.host, "block device passthrough requires a privileged container"));
            }
            let (major, minor) = (libc::major(m.rdev()) as u32, libc::minor(m.rdev()) as u32);
            let kind = if m.file_type().is_block_device() { 1 } else { 2 };
            rules.push(Rule { kind, major: Some(major), minor: Some(minor), access });
            let rel = target.trim_start_matches('/');
            nodes.push(Node { target: CString::new(rel).map_err(|_| gather_error(&d.host, "bad path"))?, mode: m.mode(), major, minor, uid: m.uid(), gid: m.gid() });
        }
    }
    Ok((nodes, rules))
}

/// Device nodes under `host`, each with its path under `container`.
fn walk(host: &Path, container: &Path, out: &mut Vec<(String, fs::Metadata)>) -> io::Result<()> {
    for e in fs::read_dir(host).map_err(|e| gather_error(&host.to_string_lossy(), errno_text(&e)))?.flatten() {
        let Ok(m) = fs::metadata(e.path()) else { continue };
        let target = container.join(e.file_name());
        if m.is_dir() {
            walk(&e.path(), &target, out)?;
        } else if m.file_type().is_char_device() || m.file_type().is_block_device() {
            out.push((target.to_string_lossy().into_owned(), m));
        }
    }
    Ok(())
}

/// Makes the device nodes in the container (relative paths looked up
/// inside `root`, its root before pivot_root). A node already there (a
/// privileged container's copy of the host's devices) is left alone.
pub fn make_nodes(root: BorrowedFd<'_>, nodes: &[Node]) -> io::Result<()> {
    for n in nodes {
        let path = Path::new(std::ffi::OsStr::from_bytes(n.target.as_bytes()));
        let at = super::inroot::open(root, path, super::inroot::Last::Node(n.mode, libc::makedev(n.major, n.minor)))?;
        if !at.created {
            continue;
        }
        let p = at.proc_path();
        // SAFETY: valid NUL-terminated path; mknod applied the umask, and the
        // node keeps the host node's mode and owner, as Docker's does.
        unsafe {
            libc::chmod(p.as_ptr(), n.mode & 0o7777);
            libc::chown(p.as_ptr(), n.uid, n.gid);
        }
    }
    Ok(())
}

/// What Docker writes in every container with a network namespace of its
/// own: a non-root process may listen on any port (nginx or Caddy on 80 as
/// a user) and ping without CAP_NET_RAW. A `--sysctl` for the same key
/// wins, as it does on Docker.
const NET_DEFAULTS: [(&str, &str); 2] = [("net/ipv4/ip_unprivileged_port_start", "0"), ("net/ipv4/ping_group_range", "0 2147483647")];

/// Puts Docker's defaults first in `sysctls`, leaving out any key the
/// container sets itself.
pub fn add_net_defaults(sysctls: &mut Vec<Sysctl>) {
    let defaults = NET_DEFAULTS
        .iter()
        .filter(|(path, _)| !sysctls.iter().any(|s| s.path == *path))
        .map(|(path, value)| Sysctl { ns: Ns::Net, path: (*path).to_owned(), value: (*value).to_owned() });
    let mine: Vec<Sysctl> = defaults.collect();
    sysctls.splice(0..0, mine);
}

thread_local! {
    static OWN_NS: std::cell::RefCell<[Option<(fs::File, (u64, u64))>; 3]> = const { std::cell::RefCell::new([None, None, None]) };
}

fn own_ns_entry(ns: Ns) -> io::Result<(std::os::fd::RawFd, (u64, u64))> {
    let (slot, name) = match ns {
        Ns::Net => (0, "net"),
        Ns::Ipc => (1, "ipc"),
        Ns::Uts => (2, "uts"),
    };
    OWN_NS.with(|arr| {
        let mut arr = arr.borrow_mut();
        if let Some((f, id)) = &arr[slot] {
            return Ok((f.as_raw_fd(), *id));
        }
        let f = fs::File::open(format!("/proc/self/ns/{name}"))?;
        let m = f.metadata()?;
        let id = (m.dev(), m.ino());
        let raw = f.as_raw_fd();
        arr[slot] = Some((f, id));
        Ok((raw, id))
    })
}

/// Writes the sysctls from the agent, inside the container's namespaces:
/// /proc/sys shows the calling task's network, IPC and UTS namespace, so
/// the agent joins the one each key belongs to, writes, and comes back.
/// Runs after the network is set up, so per-interface keys (eth0) exist.
pub fn apply_sysctls(pid: libc::pid_t, netns: Option<&fs::File>, sysctls: &[Sysctl]) -> io::Result<()> {
    let mut i = 0;
    while i < sysctls.len() {
        let ns = sysctls[i].ns;
        let mut end = i + 1;
        while end < sysctls.len() && sysctls[end].ns == ns {
            end += 1;
        }
        let (name, kind) = match ns {
            Ns::Net => ("net", libc::CLONE_NEWNET),
            Ns::Ipc => ("ipc", libc::CLONE_NEWIPC),
            Ns::Uts => ("uts", libc::CLONE_NEWUTS),
        };
        let (own_fd, own_id) = own_ns_entry(ns)?;
        let opened;
        let theirs = match (ns, netns) {
            (Ns::Net, Some(f)) => f,
            _ => {
                opened = fs::File::open(format!("/proc/{pid}/ns/{name}"))?;
                &opened
            }
        };
        let tm = theirs.metadata()?;
        // The container shares the agent's own namespace (host network,
        // directly or through `--network container:`): the key would change
        // the whole VM or Linux host. The daemon refuses this first.
        if (tm.dev(), tm.ino()) == own_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("sysctl {:?} not allowed in host {name} namespace", sysctls[i].path.replace('/', ".")),
            ));
        }
        sys::setns(theirs.as_raw_fd(), kind)?;
        let mut result = Ok(());
        for s in &sysctls[i..end] {
            if let Err(e) = fs::write(format!("/proc/sys/{}", s.path), &s.value) {
                result = Err(io::Error::new(e.kind(), format!("write sysctl key {}: {}", s.path.replace('/', "."), errno_text(&e))));
                break;
            }
        }
        // Coming back must work, or the agent itself is in the container.
        if let Err(e) = sys::setns(own_fd, kind) {
            eprintln!("kiri-init: cannot leave a container's {name} namespace: {e}");
            std::process::abort();
        }
        result?;
        i = end;
    }
    Ok(())
}

/// The limits the engine's agent sets on itself as it starts, before it
/// starts anything, so that every container and build step inherits them
/// (a run's own `--ulimit` still replaces them in the child). In the VM the
/// agent is PID 1 and has the kernel's defaults; in a WSL distro or a
/// container it has whatever started it.
///
/// No process and no core-size limit, soft or hard: dockerd and containerd
/// run with `LimitNPROC=infinity` and `LimitCORE=infinity`, so a container
/// or a BuildKit RUN says unlimited to `ulimit -u` and `ulimit -c`. The
/// kernel gives PID 1 a process limit from the memory (32142 in an 8 GiB
/// VM) and a soft core size of 0. The process limit counts a user's
/// processes in the whole VM, never root's; what holds a fork bomb back is
/// a container's pids limit (`--pids-limit`), unset by default as with
/// Docker.
pub fn agent_rlimits() -> Vec<(u32, u64, u64)> {
    vec![(libc::RLIMIT_NPROC as u32, u64::MAX, u64::MAX), (libc::RLIMIT_CORE as u32, u64::MAX, u64::MAX)]
}

/// Sets the resource limits in the child, before it drops capabilities
/// (raising a hard limit needs CAP_SYS_RESOURCE). runc's error on failure.
pub fn set_rlimits(rlimits: &[(u32, u64, u64)]) -> io::Result<()> {
    for &(res, soft, hard) in rlimits {
        let lim = [soft, hard];
        // SAFETY: prlimit64 on ourselves with a valid { cur, max } pair of u64s.
        let r = unsafe { libc::syscall(libc::SYS_prlimit64, 0, res as libc::c_long, lim.as_ptr(), std::ptr::null_mut::<u64>()) };
        if r != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(e.kind(), format!("error setting rlimit type {res}: {}", errno_text(&e))));
        }
    }
    Ok(())
}

/// An errno as Go prints it (`no such file or directory`), for messages
/// that match Docker's.
pub fn errno_text(e: &io::Error) -> String {
    let Some(n) = e.raw_os_error() else { return e.to_string() };
    // SAFETY: strerror returns a valid NUL-terminated string for any errno.
    let s = unsafe { std::ffi::CStr::from_ptr(libc::strerror(n)) }.to_string_lossy().into_owned();
    let mut c = s.chars();
    c.next().map(|f| f.to_lowercase().chain(c).collect()).unwrap_or(s)
}

/// The supplementary groups for a user: the user's own group `gid` first,
/// then (depending on `policy`) `/etc/group` memberships, then `--group-add`.
pub fn supplementary_groups(user: &str, uid: u32, gid: u32, add: &[String], policy: GroupsPolicy) -> io::Result<Vec<libc::gid_t>> {
    let group_file = user_db("/etc/group")?.unwrap_or_default();
    groups_from(&group_file, user, || user_name(uid), gid, add, policy)
}

/// [`supplementary_groups`] over `group_file`'s text; `uid_name` gives the
/// name /etc/passwd has for a numeric user.
fn groups_from(group_file: &str, user: &str, uid_name: impl FnOnce() -> Option<String>, gid: u32, add: &[String], policy: GroupsPolicy) -> io::Result<Vec<libc::gid_t>> {
    let groups: Vec<Vec<&str>> = group_file.lines().map(|l| l.split(':').collect()).filter(|f: &Vec<&str>| f.len() >= 3).collect();
    // Docker always lists the primary group, so getgroups() includes it
    // (moby's getUser starts AdditionalGids with the user's gid).
    let mut out = vec![gid];
    let (name, group) = user.split_once(':').map_or((user, None), |(u, g)| (u, Some(g)));
    let should_merge = match policy {
        GroupsPolicy::Docker => group.is_none(),
        GroupsPolicy::Merge => true,
        GroupsPolicy::Strict => false,
    };
    if should_merge {
        let name = if name.is_empty() || parse_strict_id(name).is_some() { uid_name() } else { Some(name.to_owned()) };
        if let Some(name) = name {
            for f in &groups {
                if f.get(3).is_some_and(|members| members.split(',').any(|m| m.trim() == name)) {
                    if let Some(gid) = parse_strict_id(f[2]) {
                        out.push(gid);
                    }
                }
            }
        }
    }
    for g in add {
        let rest = g.strip_prefix(['+', '-']).unwrap_or(g);
        let looks_num = !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
        let gid = if looks_num {
            parse_strict_id(g).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("group {g}: out of range")))?
        } else {
            let entry = groups
                .iter()
                .find(|f| f[0] == g)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unable to find group {g}: no matching entries in group file")))?;
            parse_strict_id(entry[2]).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("group {g}: invalid gid in group file")))?
        };
        out.push(gid);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// The largest /etc/passwd or /etc/group read (containerd's limit): an
/// image's user database is small, and a huge one is refused rather than
/// read into the agent's memory.
pub const MAX_USER_DB: u64 = 10 << 20;

/// A user database file of the container (cwd is its root): None if it has
/// none, an error if it is too large.
pub fn user_db(path: &str) -> io::Result<Option<String>> {
    use std::io::Read;
    let f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut text = String::new();
    f.take(MAX_USER_DB + 1).read_to_string(&mut text).map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
    if text.len() as u64 > MAX_USER_DB {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{path} is larger than {} MiB", MAX_USER_DB >> 20)));
    }
    Ok(Some(text))
}

/// The name /etc/passwd gives `uid`.
fn user_name(uid: u32) -> Option<String> {
    let text = user_db("/etc/passwd").ok()??;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 3 && f[2].parse() == Ok(uid)).then(|| f[0].to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_and_containers_get_no_process_or_core_size_limit_as_with_docker() {
        // dockerd and containerd run with LimitNPROC=infinity and
        // LimitCORE=infinity, and a container or a BuildKit RUN inherits
        // them: `ulimit -u` and `ulimit -c` say unlimited. The kernel gives
        // PID 1 a process limit from the memory (32142 in an 8 GiB VM) and a
        // soft core size of 0.
        const INF: u64 = u64::MAX;
        assert_eq!(agent_rlimits(), [(libc::RLIMIT_NPROC as u32, INF, INF), (libc::RLIMIT_CORE as u32, INF, INF)]);
    }

    #[test]
    fn the_users_own_group_is_a_supplementary_group_as_with_docker() {
        let group = "root:x:0:root\nwheel:x:10:root,app\napp:x:1000:\nextra:x:2000:\n";
        let groups = |user: &str, gid: u32, add: &[&str]| {
            let add: Vec<String> = add.iter().map(|g| g.to_string()).collect();
            groups_from(group, user, || Some("app".to_owned()), gid, &add, GroupsPolicy::Docker).unwrap()
        };
        // --user 1000:1000: the named group, nothing from /etc/group.
        assert_eq!(groups("1000:1000", 1000, &[]), [1000]);
        // --user app (and its uid alone): its group, then its memberships.
        assert_eq!(groups("app", 1000, &[]), [10, 1000]);
        assert_eq!(groups("1000", 1000, &[]), [10, 1000]);
        // --group-add beside it; a group given twice is listed once.
        assert_eq!(groups("1000:1000", 1000, &["2000", "app"]), [1000, 2000]);
        assert_eq!(groups("65534:1234", 1234, &[]), [1234]);
        assert!(groups_from(group, "1000:1000", || None, 1000, &["nope".to_owned()], GroupsPolicy::Docker).is_err());
        // CRI SupplementalGroupsPolicy::Strict never merges /etc/group even without `:group`.
        assert_eq!(groups_from(group, "app", || Some("app".to_owned()), 1000, &[], GroupsPolicy::Strict).unwrap(), [1000]);
        assert_eq!(groups_from(group, "1000", || Some("app".to_owned()), 1000, &["2000".into()], GroupsPolicy::Strict).unwrap(), [1000, 2000]);
        // CRI SupplementalGroupsPolicy::Merge merges /etc/group even when `:group` is given.
        assert_eq!(groups_from(group, "1000:2000", || Some("app".to_owned()), 2000, &[], GroupsPolicy::Merge).unwrap(), [10, 2000]);
    }

    fn list(lines: &[&str]) -> Vec<u8> {
        let mut buf = Vec::new();
        kiri_proto::encode_retain(&mut buf, lines);
        buf
    }

    #[test]
    fn an_all_digit_group_past_32_bits_is_not_a_name() {
        // Review 1 L1: "4294967296" fell back to a lookup by name, which an
        // image's /etc/group could map to gid 0.
        assert!(groups_from("", "0", || None, 0, &["4294967296".into()], GroupsPolicy::Docker).is_err());
        assert!(groups_from("", "0", || None, 0, &["99999999999999999999".into()], GroupsPolicy::Docker).is_err());
        assert_eq!(groups_from("", "0:0", || None, 0, &["4321".into()], GroupsPolicy::Docker).unwrap(), [0, 4321]);
    }

    #[test]
    fn a_container_gets_dockers_port_and_ping_defaults_unless_it_sets_them() {
        let mut none = Vec::new();
        add_net_defaults(&mut none);
        let keys: Vec<(&str, &str)> = none.iter().map(|s| (s.path.as_str(), s.value.as_str())).collect();
        assert_eq!(keys, [("net/ipv4/ip_unprivileged_port_start", "0"), ("net/ipv4/ping_group_range", "0 2147483647")]);
        let mut own = vec![Sysctl { ns: Ns::Net, path: "net/ipv4/ip_unprivileged_port_start".into(), value: "1024".into() }];
        add_net_defaults(&mut own);
        let keys: Vec<(&str, &str)> = own.iter().map(|s| (s.path.as_str(), s.value.as_str())).collect();
        assert_eq!(keys, [("net/ipv4/ping_group_range", "0 2147483647"), ("net/ipv4/ip_unprivileged_port_start", "1024")], "--sysctl wins");
    }

    #[test]
    fn parses_and_refuses() {
        let buf = list(&["rlimit\t7\t65536\t65536", "sysctl\tnet\tnet/core/somaxconn\t1024", "device\t/dev/fuse\t/dev/fuse\trwm", "devrule\tc\t10\t229\trwm", "group\tvideo"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let o = parse(l).unwrap();
        assert_eq!(o.rlimits, [(7, 65536, 65536)]);
        assert_eq!((o.sysctls[0].ns, o.sysctls[0].path.as_str()), (Ns::Net, "net/core/somaxconn"));
        assert_eq!(o.devices[0].container, "/dev/fuse");
        assert_eq!(o.rules.len(), 1);
        assert_eq!(o.groups, ["video"]);
        assert!(o.masked.is_none() && o.readonly.is_none());
        assert!(!o.cgroupns_host);
        let buf = list(&["masked", "readonly\t/proc/sys\t/data", "cgroupns\thost"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let o = parse(l).unwrap();
        assert_eq!(o.masked, Some(vec![]));
        assert_eq!(o.readonly, Some(vec![c"/proc/sys".to_owned(), c"/data".to_owned()]));
        assert!(o.cgroupns_host);
        assert_eq!(o.timer_slack_ns, None);
        let buf = list(&[
            "timerslack\t10000000",
            "devsync\tloop",
            "apparmor\tkiri-default",
            "selinux\tsystem_u:system_r:container_t:s0:c1,c2",
            "selinux-mount\tsystem_u:object_r:container_file_t:s0:c1,c2",
            "selinux-shared\tsystem_u:object_r:container_file_t:s0",
            "ipc\tshareable",
            "uts\thost",
        ]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let o = parse(l).unwrap();
        assert_eq!(o.timer_slack_ns, Some(10_000_000));
        assert!(o.devsync_loop);
        assert_eq!(o.apparmor.as_deref(), Some("kiri-default"));
        assert_eq!(o.selinux.as_deref(), Some("system_u:system_r:container_t:s0:c1,c2"));
        assert_eq!(o.selinux_mount.as_deref(), Some("system_u:object_r:container_file_t:s0:c1,c2"));
        assert_eq!(o.selinux_shared.as_deref(), Some("system_u:object_r:container_file_t:s0"));
        assert_eq!(o.ipc, IpcMode::Shareable);
        assert!(o.uts_host);
        let buf = list(&["ipc\tcontainer\t0123456789ab"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        assert_eq!(parse(l).unwrap().ipc, IpcMode::Container("0123456789ab".into()));
        let buf = list(&["group\tvideo"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        assert_eq!(parse(l).unwrap().apparmor, None);
        for bad_path in ["masked\tproc/kcore", "masked\t/../etc", "readonly\t/proc/../etc"] {
            let buf = list(&[bad_path]);
            let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
            assert!(parse(l).is_err(), "{bad_path}");
        }
        for bad in [
            "apparmor\t",
            "apparmor\ttwo words",
            "apparmor\ta\tb",
            "selinux",
            "selinux\t",
            "selinux\tcontainer_t",
            "selinux\tsystem_u:system_r:container_t:s0\",ro",
            "selinux-mount\tsystem_u:object_r:container_file_t:s0,uid=0",
            "selinux-shared\tsystem_u:object_r:container_file_t:s0\textra",
            "sysctl\tnet\tkernel/core_pattern\t|x",
            "sysctl\tipc\tkernel/../x\t1",
            "sysctl\tuts\tkernel/hostname\tx",
            "rlimit\t99\t1\t1",
            "device\tdev\t/x\trwm",
            "cgroupns",
            "cgroupns\tprivate",
            "cgroupns\tbogus",
            "ipc",
            "ipc\tbogus",
            "ipc\tcontainer",
            "ipc\tcontainer\t",
            "ipc\tcontainer\t../bad",
            "uts",
            "uts\tprivate",
            "uts\tbogus",
            "timerslack",
            "timerslack\t0",
            "timerslack\t1000000001",
            "timerslack\tnope",
            "devsync",
            "devsync\tall",
            "devsync\tloop\textra",
            "cgroup_parent",
            "cgroup_parent\t",
            "cgroup_parent\t/",
            "cgroup_parent\trelative/path",
            "cgroup_parent\t/kubepods/../etc",
            "cgroup_parent\t/kubepods/./p",
            "nope",
        ] {
            let buf = list(&[bad]);
            let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
            assert!(parse(l).is_err(), "{bad}");
        }

        let buf = list(&["cgroup_parent\t/kubepods/burstable/pod1/"]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        assert_eq!(parse(l).unwrap().cgroup_parent.as_deref(), Some("/kubepods/burstable/pod1"));
    }

    #[test]
    fn own_namespace_is_refused() {
        // A "container" that is this very process shares every namespace.
        let me = std::process::id() as libc::pid_t;
        let (_, own_net) = own_ns_entry(Ns::Net).unwrap();
        let me_net = fs::File::open(format!("/proc/{me}/ns/net")).unwrap().metadata().unwrap();
        let me_ipc = fs::File::open("/proc/self/ns/ipc").unwrap().metadata().unwrap();
        assert_eq!(own_net, (me_net.dev(), me_net.ino()));
        assert_ne!(own_net, (me_ipc.dev(), me_ipc.ino()));
        let s = Sysctl { ns: Ns::Net, path: "net/ipv4/ip_unprivileged_port_start".into(), value: "77".into() };
        let e = apply_sysctls(me, None, &[s]).unwrap_err();
        assert_eq!(e.to_string(), "sysctl \"net.ipv4.ip_unprivileged_port_start\" not allowed in host net namespace");
    }

    #[test]
    fn kvm_module_for_cpuinfo_and_kiri_start_autoload() {
        assert_eq!(
            kvm_module_for_cpuinfo("processor\t: 0\nflags\t\t: fpu vme de vmx sse2\n"),
            Some("kvm_intel")
        );
        assert_eq!(
            kvm_module_for_cpuinfo("processor\t: 0\nflags\t\t: fpu svm npt lbrv\n"),
            Some("kvm_amd")
        );
        assert_eq!(
            kvm_module_for_cpuinfo("processor\t: 0\nflags\t\t: fpu svm_lock vmx_disabled\n"),
            None
        );
        assert_eq!(
            kvm_module_for_cpuinfo("Features\t: fp asimd evtstrm aes pmull\n"),
            None
        );
        let script = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contrib/wsl/kiri-linux/kiri-start"),
        )
        .unwrap();
        assert!(script.contains("modprobe -q kvm_intel 9>&- 2>/dev/null || true"));
        assert!(script.contains("modprobe -q kvm_amd 9>&- 2>/dev/null || true"));
    }

    #[test]
    fn security_audit_hostopts_regressions() {
        // M5: strict numeric ID parsing rejects signed/overflow/non-digit inputs.
        assert_eq!(parse_strict_id("0"), Some(0));
        assert_eq!(parse_strict_id("1000"), Some(1000));
        for bad in ["", "+0", "-1", "4294967296", "100abc", " 0"] {
            assert_eq!(parse_strict_id(bad), None, "{bad:?} must be rejected");
        }

        // C1: unprivileged resolve_devices rejects non-/dev paths, /dev/ directory,
        // traversal, and invalid permissions.
        for (hp, cp, perms) in [
            ("/etc/passwd", "/dev/x", "r"),
            ("/dev/", "/dev/x", "rwm"),
            ("/dev/../etc/passwd", "/dev/x", "r"),
            ("/dev/null", "/dev/null", "rwmx"),
            ("/dev/null", "/dev/null", ""),
        ] {
            let mut opts = HostOpts::default();
            opts.devices.push(Device {
                host: hp.into(),
                container: cp.into(),
                perms: perms.into(),
            });
            assert!(
                resolve_devices(&opts, false).is_err(),
                "unprivileged device {hp}->{cp} ({perms}) must be rejected"
            );
        }

        // Valid unprivileged char device /dev/null succeeds.
        let mut ok_opts = HostOpts::default();
        ok_opts.devices.push(Device {
            host: "/dev/null".into(),
            container: "/dev/mynull".into(),
            perms: "rw".into(),
        });
        let (nodes, rules) = resolve_devices(&ok_opts, false).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(rules.len(), 1);

        // Unprivileged container device path outside /dev/ is rejected.
        let mut bad_cp = HostOpts::default();
        bad_cp.devices.push(Device {
            host: "/dev/null".into(),
            container: "/etc/mynull".into(),
            perms: "rw".into(),
        });
        assert!(resolve_devices(&bad_cp, false).is_err());

        // groups_policy and cpuset/hugetlb unified lines parse and validate.
        let buf = list(&[
            "groups_policy\tstrict",
            "cgroup_unified\tcpuset.cpus\t0,2-3",
            "cgroup_unified\tcpuset.mems\t0",
            "cgroup_unified\thugetlb.2MB.max\t2097152",
        ]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let parsed = parse(l).unwrap();
        assert_eq!(parsed.groups_policy, GroupsPolicy::Strict);
        assert_eq!(parsed.cgroup_unified.len(), 3);
        for bad_line in [
            "groups_policy\tbogus",
            "cgroup_unified\tcpuset.cpus\t3-1",
            "cgroup_unified\thugetlb.0MB.max\t0",
            "cgroup_unified\thugetlb.2MB.max\t-5",
        ] {
            let buf = list(&[bad_line]);
            let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
            assert!(parse(l).is_err(), "{bad_line:?} must be refused");
        }

        // User namespace mappings and join flag parse and validate.
        let buf = list(&[
            "userns_uid\t0\t65536\t65536",
            "userns_gid\t0\t65536\t65536",
            "userns_join\t1",
        ]);
        let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
        let parsed = parse(l).unwrap();
        assert!(parsed.userns_join);
        assert_eq!(parsed.mapped_root(), Some((65536, 65536)));
        assert_eq!(HostOpts::format_id_map(&parsed.userns_uids), "0 65536 65536\n");
        for bad_line in [
            "userns_uid\t0\t65536\t0",
            "userns_uid\t0\t4294967295\t2",
            "userns_gid\tabc\t65536\t1",
            "userns_join\t2",
        ] {
            let buf = list(&[bad_line]);
            let kiri_proto::Msg::Retain(l) = kiri_proto::decode(&buf).unwrap() else { panic!() };
            assert!(parse(l).is_err(), "{bad_line:?} must be refused");
        }
    }
}

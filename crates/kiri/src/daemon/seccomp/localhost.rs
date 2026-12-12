//! CRI `Localhost` seccomp profiles (M7): the kubelet names a file on the
//! node (`localhost_ref`, or the legacy `localhost/<path>`), and the
//! container runs under what it holds, or is not created.
//!
//! containerd and CRI-O read that file wherever it is. Kiri reads it only
//! from a root that `/etc/kiri/cri.toml` trusts:
//!
//! - `seccomp_root`, by default the kubelet's `/var/lib/kubelet/seccomp`
//!   (set it where the kubelet's `--root-dir` is elsewhere). Only root may
//!   own what is in it.
//! - each `[[seccomp_trusted_root]]`, with the uids that may own what is in
//!   it. There are none unless they are listed.
//!
//! `/` is never a root, and neither is anything on procfs or sysfs. The
//! Security Profiles Operator, for example, makes
//! `/var/lib/kubelet/seccomp/operator` a link to its own root, where its
//! daemon writes each profile as uid 65535; its pods load only with:
//!
//! ```toml
//! seccomp_root = "/var/lib/kubelet/seccomp"   # the default
//!
//! [[seccomp_trusted_root]]
//! path = "/var/lib/security-profiles-operator"
//! owners = [0, 65535]
//! ```
//!
//! How a reference is read ([`load`]):
//! 1. It must be an absolute path without `.` or `..`. It is opened with
//!    `O_PATH`, which reads nothing, following its links but no magic link
//!    (`/proc/<pid>/root`); the kernel then says where it leads.
//! 2. That place must lie beneath a root, as the root is reached now (a
//!    root may itself be reached through links, as a moved `--root-dir`
//!    is). The longest such root is the one.
//! 3. It is opened again from `/`, one name at a time, each from the
//!    directory above it with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|
//!    RESOLVE_NO_MAGICLINKS)`, so no link is followed. Each directory down to
//!    the root must be owned by root, and the root, each directory below it
//!    and the file by one of the root's owners. None may be writable by
//!    group or others, or lie on procfs or sysfs.
//! 4. What is found so must be a regular file, and the very file (device
//!    and inode) the reference led to, or nothing is read: a link changed
//!    in between cannot lead anywhere else. Only then is it opened for
//!    reading, through its own descriptor, so a device or FIFO never is.
//! 5. It must be at most [`MAX_PROFILE`] bytes of one JSON object with the
//!    keys of a profile: the OCI spec's, Docker's `archMap`, and the Security
//!    Profiles Operator's own `state`, `disabled` and `baseProfileName` (it
//!    writes its whole spec, with the base profile's rules already merged
//!    in). Those last four filter nothing and are dropped, as containerd's
//!    decoder drops them; any other key is refused.
//!
//! `cri.toml` is read again for each profile: a change needs no restart, and
//! a file that cannot be read fails only the creates made while it cannot.
//! The profile is compiled by [`super::compile`] when the container is
//! created, so one Kiri cannot apply fails the create too. Anything wrong is
//! an error: Kiri's default filter never stands in for the file.

use serde_json::Value;

/// The kubelet's own seccomp root, under its default `--root-dir`.
pub const DEFAULT_ROOT: &str = "/var/lib/kubelet/seccomp";

/// The node's CRI settings.
pub const CONFIG: &str = "/etc/kiri/cri.toml";

/// The table that adds a trusted root.
pub const TRUSTED: &str = "seccomp_trusted_root";

/// Far above any real profile (Docker's default is about 20 KiB), and far
/// below the 1 MiB a container's spec may take.
pub const MAX_PROFILE: u64 = 256 << 10;

/// The top-level keys of the OCI runtime spec's `linux.seccomp`.
const KEYS: [&str; 7] = ["defaultAction", "defaultErrnoRet", "architectures", "flags", "listenerPath", "listenerMetadata", "syscalls"];

/// Keys that filter nothing: Docker's `archMap` (Kiri filters the native
/// architecture only), and what the Security Profiles Operator writes of its
/// own spec.
const DROPPED: [&str; 4] = ["archMap", "state", "disabled", "baseProfileName"];

/// A directory profiles are read from, and the uids that may own what is
/// in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub path: String,
    pub owners: Vec<u32>,
}

/// The roots the text of `cri.toml` gives (`None`: there is no file):
/// `seccomp_root` (or [`DEFAULT_ROOT`]) first, owned by root, then each
/// `[[seccomp_trusted_root]]`. Only those keys are read here, each value on
/// its line: a path as a TOML string without escapes, owners as a list of
/// uids. Anything else about them is an error.
pub fn config_from(toml: Option<&str>) -> Result<Vec<Root>, String> {
    #[derive(PartialEq)]
    enum At {
        Top,
        Trusted,
        Other,
    }
    let mut at = At::Top;
    let mut root = None;
    let mut extra: Vec<(Option<&str>, Option<Vec<u32>>)> = Vec::new();
    for (n, line) in toml.unwrap_or_default().lines().enumerate() {
        let line = line.trim();
        let bad = |what: String| format!("{CONFIG}, line {}: {what}", n + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let table = header.strip_prefix('[').and_then(|t| t.split_once("]]")).map(|(t, _)| t.trim());
            at = if table == Some(TRUSTED) {
                extra.push((None, None));
                At::Trusted
            } else {
                At::Other
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            if at == At::Trusted {
                return Err(bad(format!("{line:?} in [[{TRUSTED}]] is not a key = value line")));
            }
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match at {
            At::Top if key == "seccomp_root" => {
                if root.is_some() {
                    return Err(bad("seccomp_root is set twice".into()));
                }
                root = Some(string(value).ok_or_else(|| bad("seccomp_root must be a quoted path without escapes".into()))?);
            }
            At::Top | At::Other => {}
            At::Trusted => {
                let e = extra.last_mut().expect("a table was opened");
                match key {
                    "path" if e.0.is_none() => e.0 = Some(string(value).ok_or_else(|| bad("path must be a quoted path without escapes".into()))?),
                    "owners" if e.1.is_none() => e.1 = Some(uids(value).ok_or_else(|| bad("owners must be a list of uids, such as [0, 65535]".into()))?),
                    "path" | "owners" => return Err(bad(format!("{key} is set twice"))),
                    k => return Err(bad(format!("unknown key {k:?} in [[{TRUSTED}]]"))),
                }
            }
        }
    }
    let mut roots = vec![Root { path: dir("seccomp_root", root.unwrap_or(DEFAULT_ROOT))?, owners: vec![0] }];
    for (path, owners) in extra {
        let path = path.ok_or_else(|| format!("{CONFIG}: a [[{TRUSTED}]] has no path"))?;
        let owners = owners.ok_or_else(|| format!("{CONFIG}: [[{TRUSTED}]] {path:?} has no owners"))?;
        let path = dir(TRUSTED, path)?;
        if roots.iter().any(|r| r.path == path) {
            return Err(format!("{CONFIG}: {path} is listed twice"));
        }
        roots.push(Root { path, owners });
    }
    Ok(roots)
}

/// A root as written: absolute, without `.` or `..`, and not `/`.
fn dir(key: &str, p: &str) -> Result<String, String> {
    if !p.starts_with('/') || p.contains('\0') || p.split('/').any(|c| c == "." || c == "..") {
        return Err(format!("{CONFIG}: {key} {p:?} must be an absolute path without . or .."));
    }
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(format!("{CONFIG}: {key} must not be /: profiles are read only from a directory kept for them"));
    }
    Ok(trimmed.to_owned())
}

/// A TOML basic ("...") or literal ('...') string with nothing after it
/// but a comment.
fn string(v: &str) -> Option<&str> {
    let q = v.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let end = v[1..].find(q)? + 1;
    let s = &v[1..end];
    let rest = v[end + 1..].trim();
    (!(q == '"' && s.contains('\\')) && (rest.is_empty() || rest.starts_with('#'))).then_some(s)
}

/// A one-line TOML list of uids, not empty, with nothing after it but a
/// comment.
fn uids(v: &str) -> Option<Vec<u32>> {
    let (list, rest) = v.strip_prefix('[')?.split_once(']')?;
    let rest = rest.trim();
    if !(rest.is_empty() || rest.starts_with('#')) {
        return None;
    }
    let ids: Option<Vec<u32>> = list.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| s.parse::<u32>().ok().filter(|u| *u != u32::MAX)).collect();
    ids.filter(|l| !l.is_empty())
}

/// The roots in `cri.toml`, read now; no file gives the defaults.
#[cfg(target_os = "linux")]
pub fn config() -> Result<Vec<Root>, String> {
    config_at_checked(std::path::Path::new(CONFIG), true)
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn config_at(path: &std::path::Path) -> Result<Vec<Root>, String> {
    #[cfg(target_os = "linux")]
    {
        config_at_checked(path, false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        match std::fs::read_to_string(path) {
            Ok(text) => config_from(Some(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => config_from(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }
}

#[cfg(target_os = "linux")]
fn config_at_checked(path: &std::path::Path, require_root: bool) -> Result<Vec<Root>, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return config_from(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let md = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
    if !md.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if require_root && md.uid() != 0 {
        return Err(format!("{}: must be owned by root (uid {})", path.display(), md.uid()));
    }
    if md.mode() & 0o022 != 0 {
        return Err(format!("{}: writable by group or others", path.display()));
    }
    let mut text = String::new();
    f.by_ref()
        .take(MAX_PROFILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if text.len() as u64 > MAX_PROFILE {
        return Err(format!("{}: larger than {MAX_PROFILE} bytes", path.display()));
    }
    config_from(Some(&text))
}

/// A reference's text: an absolute path without `.` or `..`.
pub fn check_reference(reference: &str) -> Result<(), String> {
    if !reference.starts_with('/') || reference.contains('\0') {
        return Err(format!("seccomp profile {reference:?}: the path must be absolute"));
    }
    if reference.split('/').any(|c| c == "." || c == "..") {
        return Err(format!("seccomp profile {reference:?}: . and .. are refused"));
    }
    Ok(())
}

/// The names of `path` below the directory `root`, both as the kernel
/// gives them (absolute, without links); `None` unless it is below it.
pub fn below<'a>(root: &str, path: &'a str) -> Option<Vec<&'a str>> {
    let rest = path.strip_prefix(root.trim_end_matches('/'))?.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').filter(|c| !c.is_empty()).collect();
    (!parts.is_empty()).then_some(parts)
}

/// The profile `reference` names, read from the root it leads into and
/// checked (see the module's text).
#[cfg(target_os = "linux")]
pub fn load(roots: &[Root], reference: &str) -> Result<Value, String> {
    walk::load("/", &[0], roots, reference)
}

#[cfg(target_os = "linux")]
mod walk {
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    use super::{below, check_reference, profile, Root, CONFIG, MAX_PROFILE};
    use serde_json::Value;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    /// One name below a directory already checked, through no link.
    const STEP: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    const SYSFS_MAGIC: i64 = 0x6265_6572;

    /// `openat2` for the path only (`O_PATH`): nothing is read or opened.
    fn open_path(dir: RawFd, path: &str, flags: i32, resolve: u64) -> io::Result<OwnedFd> {
        let path = std::ffi::CString::new(path).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let how = OpenHow { flags: (flags | libc::O_PATH | libc::O_CLOEXEC) as u64, mode: 0, resolve };
        // SAFETY: openat2 with a NUL-terminated path and an open_how of the
        // stated size; the result is owned right away.
        let fd = unsafe { libc::syscall(libc::SYS_openat2, dir, path.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn stat(fd: &OwnedFd) -> io::Result<libc::stat> {
        // SAFETY: fstat fills a zeroed stat on a descriptor we hold.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    fn fs_type(fd: &OwnedFd) -> io::Result<i64> {
        // SAFETY: fstatfs fills a zeroed statfs on a descriptor we hold.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        #[allow(clippy::unnecessary_cast)]
        Ok(st.f_type as i64)
    }

    /// Where a descriptor is, as the kernel says.
    fn path_of(fd: &OwnedFd) -> io::Result<String> {
        let p = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
        p.into_os_string().into_string().map_err(|_| io::Error::other("the path is not UTF-8"))
    }

    fn same(a: &libc::stat, b: &libc::stat) -> bool {
        a.st_dev == b.st_dev && a.st_ino == b.st_ino
    }

    fn who(owners: &[u32]) -> String {
        match owners {
            [0] => "only root".to_owned(),
            _ => format!("only uids {}", owners.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")),
        }
    }

    /// Whether what `fd` holds can be trusted: on neither procfs nor sysfs,
    /// owned by one of `owners`, writable by neither group nor others.
    fn check(fd: &OwnedFd, owners: &[u32], what: &dyn Fn() -> String) -> Result<libc::stat, String> {
        let st = stat(fd).map_err(|e| format!("{}: {e}", what()))?;
        match fs_type(fd).map_err(|e| format!("{}: {e}", what()))? {
            PROC_SUPER_MAGIC => return Err(format!("{} is on procfs", what())),
            SYSFS_MAGIC => return Err(format!("{} is on sysfs", what())),
            _ => {}
        }
        if !owners.contains(&st.st_uid) {
            return Err(format!("{} is owned by uid {}: {} may own it", what(), st.st_uid, who(owners)));
        }
        if st.st_mode & 0o022 != 0 {
            return Err(format!("{} is writable by group or others", what()));
        }
        Ok(st)
    }

    /// [`super::load`], with the walk starting at `top`, whose directories
    /// down to a root `above` must own (`/` and root, but for the tests).
    pub fn load(top: &str, above: &[u32], roots: &[Root], reference: &str) -> Result<Value, String> {
        check_reference(reference)?;
        let name = || format!("seccomp profile {reference:?}");
        let outside_err = || {
            let first = roots.first().map_or(super::DEFAULT_ROOT, |r| r.path.as_str());
            let others = if roots.len() > 1 { " and every trusted root" } else { "" };
            format!("{} is outside the seccomp root {first}{others} (seccomp_root and [[{}]] in {CONFIG})", name(), super::TRUSTED)
        };

        // Resolve configured roots first so invalid roots (like `/` -> "leads to /")
        // are always caught and so we can distinguish in-root missing files from
        // out-of-root paths without exposing a host-wide path-existence oracle.
        let mut resolved_roots: Vec<(&Root, String, OwnedFd)> = Vec::new();
        let mut syntax_in_root = false;
        for r in roots {
            if below(&r.path, reference).is_some() {
                syntax_in_root = true;
            }
            let fd = match open_path(libc::AT_FDCWD, &r.path, libc::O_DIRECTORY, RESOLVE_NO_MAGICLINKS) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(format!("seccomp root {}: {e}", r.path)),
            };
            let real = path_of(&fd).map_err(|e| format!("seccomp root {}: {e}", r.path))?;
            if real == "/" {
                return Err(format!("seccomp root {} leads to /: profiles are read only from a directory kept for them", r.path));
            }
            if below(&real, reference).is_some() {
                syntax_in_root = true;
            }
            resolved_roots.push((r, real, fd));
        }

        // Where the reference leads, its links followed: nothing is read.
        let target = open_path(libc::AT_FDCWD, reference, 0, RESOLVE_NO_MAGICLINKS).map_err(|e| match e.raw_os_error() {
            Some(libc::ENOENT) if !syntax_in_root => outside_err(),
            Some(libc::ENOENT) => format!("{}: no such file", name()),
            Some(libc::ELOOP) => format!("{}: too many links, or a magic link, on its path", name()),
            Some(libc::ENOSYS) => format!("{}: reading it needs openat2 (Linux 5.6 or later)", name()),
            _ if !syntax_in_root => outside_err(),
            _ => format!("{}: {e}", name()),
        })?;
        let led_to = stat(&target).map_err(|e| format!("{}: {e}", name()))?;
        let resolved = path_of(&target).map_err(|e| format!("{}: {e}", name()))?;

        // The longest root the resolved target lies beneath.
        let mut found: Option<(&Root, String, OwnedFd)> = None;
        for (r, real, fd) in resolved_roots {
            if below(&real, &resolved).is_some() && found.as_ref().is_none_or(|(_, f, _)| real.len() > f.len()) {
                found = Some((r, real, fd));
            }
        }
        let Some((root, real, root_fd)) = found else {
            return Err(outside_err());
        };

        // From the top down to the root, one name at a time.
        let to_root = below(top, &real).ok_or_else(|| format!("seccomp root {real} is not below {top}"))?;
        let mut dir = open_path(libc::AT_FDCWD, top, libc::O_DIRECTORY, RESOLVE_NO_SYMLINKS).map_err(|e| format!("{top}: {e}"))?;
        check(&dir, above, &|| format!("{}: directory {top}", name()))?;
        let mut path = top.trim_end_matches('/').to_owned();
        for (i, c) in to_root.iter().enumerate() {
            path = format!("{path}/{c}");
            dir = open_path(dir.as_raw_fd(), c, libc::O_DIRECTORY, STEP).map_err(|e| format!("seccomp root {} changed while {} was read: {path}: {e}", root.path, name()))?;
            let owners = if i + 1 == to_root.len() { &root.owners[..] } else { above };
            check(&dir, owners, &|| format!("{}: directory {path}", name()))?;
        }
        let root_now = stat(&root_fd).map_err(|e| format!("seccomp root {}: {e}", root.path))?;
        if !same(&stat(&dir).map_err(|e| format!("{path}: {e}"))?, &root_now) {
            return Err(format!("seccomp root {} changed while {} was read", root.path, name()));
        }

        // Below the root: each directory, then the file.
        let parts = below(&real, &resolved).expect("found below it");
        for (i, c) in parts.iter().enumerate() {
            path = format!("{path}/{c}");
            let last = i + 1 == parts.len();
            let fd = open_path(dir.as_raw_fd(), c, if last { libc::O_NOFOLLOW } else { libc::O_DIRECTORY }, STEP).map_err(|e| format!("{} changed while it was read: {path}: {e}", name()))?;
            if last && stat(&fd).map_err(|e| format!("{}: {e}", name()))?.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(format!("{} is not a regular file", name()));
            }
            check(&fd, &root.owners, &|| if last { name() } else { format!("{}: directory {path}", name()) })?;
            dir = fd;
        }
        if !same(&stat(&dir).map_err(|e| format!("{}: {e}", name()))?, &led_to) {
            return Err(format!("{} changed while it was read", name()));
        }

        // Read through the descriptor checked: that same regular file.
        let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC).open(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(|e| format!("{}: {e}", name()))?;
        let meta = file.metadata().map_err(|e| format!("{}: {e}", name()))?;
        if meta.dev() != led_to.st_dev as u64 || meta.ino() != led_to.st_ino as u64 {
            return Err(format!("{} changed while it was read", name()));
        }
        let mut text = String::new();
        file.take(MAX_PROFILE + 1).read_to_string(&mut text).map_err(|e| format!("{}: {e}", name()))?;
        if text.len() as u64 > MAX_PROFILE {
            return Err(format!("{} is larger than {MAX_PROFILE} bytes", name()));
        }
        profile(&text).map_err(|e| format!("{}: {e}", name()))
    }
}

/// A profile file's text as the spec's `linux.seccomp`: one JSON object
/// with the OCI keys, the [`DROPPED`] ones taken out.
pub fn profile(text: &str) -> Result<Value, String> {
    let mut v: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let o = v.as_object_mut().ok_or("not a JSON object")?;
    if let Some(k) = o.keys().find(|k| !KEYS.contains(&k.as_str()) && !DROPPED.contains(&k.as_str())) {
        return Err(format!("unknown key {k:?}"));
    }
    o.retain(|k, _| KEYS.contains(&k.as_str()));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(path: &str, owners: &[u32]) -> Root {
        Root { path: path.into(), owners: owners.to_vec() }
    }

    #[test]
    fn the_roots_come_from_cri_toml() {
        let only = |toml: &str| config_from(Some(toml));
        assert_eq!(config_from(None).unwrap(), [root(DEFAULT_ROOT, &[0])]);
        assert_eq!(only("node = true\n").unwrap(), [root(DEFAULT_ROOT, &[0])]);
        assert_eq!(only("# c\nnode = true\nseccomp_root = \"/data/kubelet/seccomp/\"  # moved\n").unwrap(), [root("/data/kubelet/seccomp", &[0])]);
        assert_eq!(only("seccomp_root='/srv/k'\n").unwrap(), [root("/srv/k", &[0])]);
        // The Security Profiles Operator's root, as the docs give it.
        let spo = "seccomp_root = \"/var/lib/kubelet/seccomp\"\n\n[[seccomp_trusted_root]]\npath = \"/var/lib/security-profiles-operator\"\nowners = [0, 65535]  # its daemon\n";
        assert_eq!(only(spo).unwrap(), [root(DEFAULT_ROOT, &[0]), root("/var/lib/security-profiles-operator", &[0, 65535])]);
        let two = "[[ seccomp_trusted_root ]]\nowners = [7,]\npath = '/a'\n[cni]\npath = \"x\"\n[[seccomp_trusted_root]]\npath = \"/b/\"\nowners = [0]\n";
        assert_eq!(only(two).unwrap(), [root(DEFAULT_ROOT, &[0]), root("/a", &[7]), root("/b", &[0])]);
        // A key in another table is not the top-level one.
        assert_eq!(only("[cni]\nseccomp_root = \"/x\"\n").unwrap(), [root(DEFAULT_ROOT, &[0])]);
        let t = |body: &str| format!("[[seccomp_trusted_root]]\n{body}");
        for bad in [
            "seccomp_root = /x".to_owned(),
            "seccomp_root = \"x/y\"".into(),
            "seccomp_root = \"/a/../b\"".into(),
            "seccomp_root = \"/a\\\\b\"".into(),
            "seccomp_root = \"/a\" b".into(),
            "seccomp_root = \"/a\nseccomp_root = \"/b\"".into(),
            // `/` is never a root.
            "seccomp_root = \"/\"".into(),
            "seccomp_root = \"//\"".into(),
            t("path = \"/\"\nowners = [0]"),
            t("path = \"/a\""),
            t("owners = [0]"),
            t("path = \"/a\"\nowners = []"),
            t("path = \"/a\"\nowners = [-1]"),
            t("path = \"/a\"\nowners = [4294967295]"),
            t("path = \"/a\"\nowners = 0"),
            t("path = \"/a\"\nowners = [0]\nowners = [1]"),
            t("path = \"/a\"\nowners = [0]\nmode = 1"),
            t("path = \"/var/lib/kubelet/seccomp\"\nowners = [0]"),
        ] {
            assert!(only(&bad).is_err(), "{bad:?} was taken");
        }
        assert!(only("seccomp_root = \"/\"").unwrap_err().contains("must not be /"));
    }

    /// A `cri.toml` that cannot be read fails the creates made then, and is
    /// read again for the next one: the error is not kept.
    #[test]
    fn a_config_error_is_not_kept() {
        let dir = std::env::temp_dir().join(format!("kiri-seccomp-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let at = dir.join("cri.toml");
        std::fs::create_dir_all(&at).unwrap(); // a directory, which cannot be read as the file
        assert!(config_at(&at).is_err());
        std::fs::remove_dir(&at).unwrap();
        assert_eq!(config_at(&at).unwrap(), [root(DEFAULT_ROOT, &[0])]);
        std::fs::write(&at, "seccomp_root = \"/srv/k\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert_eq!(config_at(&at).unwrap(), [root("/srv/k", &[0])]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn references_are_plain_absolute_paths() {
        assert!(check_reference("/var/lib/kubelet/seccomp/operator/ns/p.json").is_ok());
        for bad in ["a.json", "/var/lib/kubelet/seccomp/../x.json", "/var/lib/kubelet/seccomp/./a.json", "/var/lib/kubelet/seccomp/a\0"] {
            assert!(check_reference(bad).is_err(), "{bad:?} was taken");
        }
        assert_eq!(below("/var/lib/k", "/var/lib/k/a/b.json").unwrap(), ["a", "b.json"]);
        assert_eq!(below("/", "/tmp/a.json").unwrap(), ["tmp", "a.json"]);
        for (r, p) in [("/var/lib/k", "/var/lib/k"), ("/var/lib/k", "/var/lib/kx/a.json"), ("/var/lib/k", "/etc/a.json")] {
            assert!(below(r, p).is_none(), "{p} below {r}");
        }
    }

    #[test]
    fn profile_files_hold_a_profile() {
        assert_eq!(profile(r#"{"defaultAction":"SCMP_ACT_ALLOW","archMap":[]}"#).unwrap(), serde_json::json!({"defaultAction": "SCMP_ACT_ALLOW"}));
        // What the Security Profiles Operator writes: its whole spec.
        let spo = r#"{"state":"Enabled","baseProfileName":"runc-v1.2.0","defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"}]}"#;
        assert_eq!(profile(spo).unwrap(), serde_json::json!({"defaultAction": "SCMP_ACT_ERRNO", "architectures": ["SCMP_ARCH_X86_64"], "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW"}]}));
        assert!(profile("[]").is_err());
        assert!(profile("not json").is_err());
        assert!(profile(r#"{"defaultAction":"SCMP_ACT_ALLOW","comment":"x"}"#).unwrap_err().contains("comment"));
    }

    /// The tree the file tests read from, under a top of the test's own
    /// (owned by the user running it, who stands for root here).
    #[cfg(target_os = "linux")]
    struct Tree {
        top: std::path::PathBuf,
        me: u32,
    }

    #[cfg(target_os = "linux")]
    impl Tree {
        fn new(name: &str) -> Tree {
            let top = std::env::temp_dir().join(format!("kiri-seccomp-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&top);
            std::fs::create_dir_all(&top).unwrap();
            // SAFETY: geteuid cannot fail.
            let t = Tree { top, me: unsafe { libc::geteuid() } };
            t.mode("", 0o755);
            t
        }
        fn at(&self, p: &str) -> String {
            format!("{}/{p}", self.top.display()).trim_end_matches('/').to_owned()
        }
        fn mode(&self, p: &str, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.at(p), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn dir(&self, p: &str) {
            let mut sofar = String::new();
            for c in p.split('/') {
                sofar = if sofar.is_empty() { c.to_owned() } else { format!("{sofar}/{c}") };
                let _ = std::fs::create_dir(self.at(&sofar));
                self.mode(&sofar, 0o755);
            }
        }
        fn file(&self, p: &str, text: &str) {
            std::fs::write(self.at(p), text).unwrap();
            self.mode(p, 0o644);
        }
        fn link(&self, p: &str, to: &str) {
            std::os::unix::fs::symlink(to, self.at(p)).unwrap();
        }
        fn load(&self, roots: &[Root], reference: &str) -> Result<Value, String> {
            walk::load(&self.at(""), &[self.me], roots, reference)
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }

    #[cfg(target_os = "linux")]
    const P: &str = r#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["sethostname"],"action":"SCMP_ACT_ERRNO"}]}"#;

    /// The checks on the file itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_plain_file_below_the_root_is_read() {
        let t = Tree::new("file");
        t.dir("k/sub");
        t.file("outside.json", P);
        t.file("k/sub/p.json", P);
        t.link("k/link.json", &t.at("outside.json"));
        t.link("k/up", &t.at(""));
        std::fs::write(t.at("k/big.json"), vec![b' '; MAX_PROFILE as usize + 1]).unwrap();
        t.mode("k/big.json", 0o644);
        let roots = [root(&t.at("k"), &[t.me])];
        let load = |p: &str| t.load(&roots, &t.at(p));

        assert_eq!(load("k/sub/p.json").unwrap()["syscalls"][0]["names"][0], "sethostname");
        assert!(load("k/missing.json").unwrap_err().contains("no such file"));
        assert!(load("k/link.json").unwrap_err().contains("outside the seccomp root"));
        assert!(load("k/up/outside.json").unwrap_err().contains("outside the seccomp root"));
        assert!(load("k/../outside.json").unwrap_err().contains(". and .."));
        assert!(load("outside.json").unwrap_err().contains("outside the seccomp root"));
        assert!(load("k/sub").unwrap_err().contains("not a regular file"));
        assert!(load("k").unwrap_err().contains("outside the seccomp root"));
        assert!(load("k/big.json").unwrap_err().contains("larger"));
        // A link that stays below the root leads to a file it checks.
        t.link("k/again.json", &t.at("k/sub/p.json"));
        assert!(load("k/again.json").is_ok());
        let theirs = [root(&t.at("k"), &[t.me + 1])];
        assert!(t.load(&theirs, &t.at("k/sub/p.json")).unwrap_err().contains(&format!("is owned by uid {}", t.me)));
    }

    /// A FIFO (or a device) is looked at through `O_PATH` only: it is never
    /// opened, so a writer waiting on it stays waiting.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_fifo_or_device_is_never_opened() {
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        let t = Tree::new("fifo");
        t.dir("k");
        let fifo = t.at("k/fifo.json");
        let c = std::ffi::CString::new(fifo.as_str()).unwrap();
        // SAFETY: a plain mkfifo on a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        t.mode("k/fifo.json", 0o644);
        let opened = std::sync::Arc::new(AtomicBool::new(false));
        let writer = {
            let (fifo, opened) = (fifo.clone(), opened.clone());
            std::thread::spawn(move || {
                let f = std::fs::OpenOptions::new().write(true).open(&fifo);
                opened.store(true, Ordering::SeqCst);
                f.is_ok()
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        let roots = [root(&t.at("k"), &[t.me])];
        assert!(t.load(&roots, &fifo).unwrap_err().contains("not a regular file"));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!opened.load(Ordering::SeqCst), "the FIFO was opened for reading");
        let _release = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&fifo).unwrap();
        assert!(writer.join().unwrap());
        // A device the same way: never opened, and refused.
        let dev = [root("/dev", &[0])];
        assert!(walk::load("/", &[0], &dev, "/dev/null").unwrap_err().contains("not a regular file"));
    }

    /// Group- or world-writable files and directories are refused, from the
    /// top down to the file.
    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_writable_by_others_is_trusted() {
        let t = Tree::new("writable");
        t.dir("k/gw");
        t.dir("mid/k2");
        t.file("k/p.json", P);
        t.file("k/ww.json", P);
        t.mode("k/ww.json", 0o646);
        t.file("k/gw/p.json", P);
        t.mode("k/gw", 0o775);
        t.file("mid/k2/p.json", P);
        t.mode("mid", 0o775);
        let roots = [root(&t.at("k"), &[t.me]), root(&t.at("mid/k2"), &[t.me])];
        let load = |p: &str| t.load(&roots, &t.at(p));
        assert!(load("k/p.json").is_ok());
        assert!(load("k/ww.json").unwrap_err().contains("writable by group or others"));
        let e = load("k/gw/p.json").unwrap_err();
        assert!(e.contains("directory") && e.contains("/k/gw is writable by group or others"), "{e}");
        let e = load("mid/k2/p.json").unwrap_err();
        assert!(e.contains("/mid is writable by group or others"), "{e}");
        t.mode("k", 0o777);
        assert!(load("k/p.json").unwrap_err().contains("writable by group or others"));
        t.mode("k", 0o755);
        t.mode("", 0o775);
        assert!(load("k/p.json").unwrap_err().contains("writable by group or others"));
        t.mode("", 0o755);
    }

    /// The Security Profiles Operator's layout: a link in the kubelet's
    /// root to the operator's own, whose daemon owns the files there. They
    /// load only once that root is trusted, with that owner.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_trusted_root_takes_its_owners_profiles() {
        let t = Tree::new("spo");
        t.dir("kubelet/seccomp");
        t.dir("spo/default");
        t.file("spo/default/p.json", P);
        t.link("kubelet/seccomp/operator", &t.at("spo"));
        let reference = t.at("kubelet/seccomp/operator/default/p.json");
        let kubelet = root(&t.at("kubelet/seccomp"), &[t.me + 1]);
        assert!(t.load(std::slice::from_ref(&kubelet), &reference).unwrap_err().contains("outside the seccomp root"));
        let spo = [kubelet.clone(), root(&t.at("spo"), &[t.me + 1, t.me])];
        assert_eq!(t.load(&spo, &reference).unwrap()["syscalls"][0]["names"][0], "sethostname");
        // Named by its own path too.
        assert!(t.load(&spo, &t.at("spo/default/p.json")).is_ok());
        let not_theirs = [kubelet, root(&t.at("spo"), &[t.me + 1])];
        assert!(t.load(&not_theirs, &reference).unwrap_err().contains("is owned by uid"));
        // A root that is a link is followed to where it is now.
        t.link("spo-link", &t.at("spo"));
        let linked = [root(&t.at("spo-link"), &[t.me])];
        assert!(t.load(&linked, &reference).is_ok());
    }

    /// `/`, procfs and sysfs are never roots, even reached through a link.
    #[cfg(target_os = "linux")]
    #[test]
    fn slash_procfs_and_sysfs_are_never_roots() {
        let t = Tree::new("special");
        t.link("slash", "/");
        assert!(t.load(&[root(&t.at("slash"), &[0, t.me])], "/etc/hostname").unwrap_err().contains("leads to /"));
        let proc = [root("/proc/self", &[0])];
        assert!(walk::load("/", &[0], &proc, "/proc/self/status").unwrap_err().contains("procfs"));
        let sys = [root("/sys/kernel", &[0])];
        assert!(walk::load("/", &[0], &sys, "/sys/kernel/uevent_seqnum").unwrap_err().contains("sysfs"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn outside_root_does_not_leak_path_existence_and_config_rejects_writable() {
        let t = Tree::new("oracle");
        t.dir("k");
        let roots = [root(&t.at("k"), &[t.me])];
        // Non-existent path outside root must return the exact same "outside the seccomp root"
        // error as an existing path outside root (no arbitrary host path existence oracle).
        let err_missing = t.load(&roots, &t.at("definitely-missing.json")).unwrap_err();
        assert!(err_missing.contains("outside the seccomp root"), "{err_missing}");
        assert!(!err_missing.contains("no such file"), "{err_missing}");

        // Group/world-writable cri.toml must be refused.
        let cfg = std::path::PathBuf::from(t.at("cri.toml"));
        std::fs::write(&cfg, "seccomp_root = \"/srv/k\"\n").unwrap();
        t.mode("cri.toml", 0o664);
        assert!(config_at_checked(&cfg, false).unwrap_err().contains("writable"));
        t.mode("cri.toml", 0o644);
        assert_eq!(config_at_checked(&cfg, false).unwrap(), [root("/srv/k", &[0])]);
    }
}

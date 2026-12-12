//! SELinux execution labels, mount `context="..."` formatting, and safe
//! non-symlink-following bind/volume relabelling (`:z` and `:Z`).
//!
//! On a Linux host with SELinux enabled and `container-selinux` installed, the
//! daemon sends `selinux`, `selinux-mount`, and `selinux-shared` in `hostopts`.
//! Elsewhere none of those lines is sent, and containers run as before.

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::sys;

/// `statfs.f_type` of procfs.
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// `statfs.f_type` of selinuxfs.
const SELINUX_MAGIC: i64 = 0xf97c_ff8c;

/// Extended attribute storing an inode's SELinux context.
pub const XATTR_SELINUX: &CStr = c"security.selinux";

const FORBIDDEN_RELABEL_PATHS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/etc/passwd",
    "/etc/pki",
    "/etc/shadow",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/media",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libx32",
    "/usr/sbin",
    "/var",
    "/var/lib",
    "/var/lib/kiri",
    "/var/log",
    "/var/run",
];

fn valid_ident(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && val.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_cat(tok: &str) -> bool {
    let parse_one = |s: &str| -> Option<u16> {
        let digits = s.strip_prefix('c')?;
        if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u16 = digits.parse().ok()?;
        (n < 1024).then_some(n)
    };
    match tok.split_once('.') {
        None => parse_one(tok).is_some(),
        Some((a, b)) => match (parse_one(a), parse_one(b)) {
            (Some(lo), Some(hi)) => lo <= hi,
            _ => false,
        },
    }
}

fn valid_mls_half(half: &str) -> bool {
    let (sens, cats) = match half.split_once(':') {
        Some((s, c)) => (s, Some(c)),
        None => (half, None),
    };
    let Some(s_digits) = sens.strip_prefix('s') else { return false };
    if s_digits.is_empty() || s_digits.len() > 5 || !s_digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match cats {
        None => true,
        Some(c) if c.is_empty() => false,
        Some(c) => c.split(',').all(valid_cat),
    }
}

fn valid_level(val: &str) -> bool {
    if val.is_empty() || val.len() > 128 {
        return false;
    }
    match val.split_once('-') {
        None => valid_mls_half(val),
        Some((lo, hi)) => !hi.contains('-') && valid_mls_half(lo) && valid_mls_half(hi),
    }
}

/// Validates a full four-field SELinux context (`user:role:type:level`) before
/// writing it to procfs or embedding it inside `context="<label>"`.
/// Quotes, `=`, whitespace, slashes, and NUL/control bytes are strictly rejected.
pub fn valid_context(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 255 {
        return false;
    }
    let mut parts = raw.splitn(4, ':');
    let (Some(user), Some(role), Some(kind), Some(level)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    valid_ident(user) && valid_ident(role) && valid_ident(kind) && valid_level(level)
}

/// Appends `,context="<label>"` (or `context="<label>"` when `opts` is empty)
/// unless `label` is `None` or `opts` already carries an explicit SELinux mount
/// context option.
pub fn append_context(opts: &str, label: Option<&str>) -> String {
    let Some(lbl) = label.filter(|l| valid_context(l)) else {
        return opts.to_owned();
    };
    let has_ctx = opts.split(',').any(|o| {
        o.starts_with("context=")
            || o.starts_with("fscontext=")
            || o.starts_with("defcontext=")
            || o.starts_with("rootcontext=")
    });
    if has_ctx {
        return opts.to_owned();
    }
    if opts.is_empty() {
        format!("context=\"{lbl}\"")
    } else {
        format!("{opts},context=\"{lbl}\"")
    }
}

/// Whether SELinux selinuxfs is mounted on `/sys/fs/selinux`.
pub fn is_mounted() -> bool {
    let Ok(c) = CString::new("/sys/fs/selinux") else { return false };
    // SAFETY: `st` is zeroed plain data and `c` is a valid C string.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: statfs writes into `st`.
    unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == SELINUX_MAGIC }
}

/// Whether SELinux is currently mounted and in enforcing mode (`1`) on `/sys/fs/selinux`.
pub fn is_enforcing() -> bool {
    if !is_mounted() {
        return false;
    }
    fs::read_to_string("/sys/fs/selinux/enforce").is_ok_and(|s| s.trim() == "1")
}

/// Default read-only container image layer label from `container-selinux`.
pub const RO_LAYER_LABEL: &str = "system_u:object_r:container_ro_file_t:s0";

/// Ensures an unpacked overlayfs lower-layer directory carries `container_ro_file_t`
/// when SELinux is active, so confined `container_t` processes can read and map
/// shared libraries from `/var/lib/kiri/layers` even when `container-selinux`
/// does not ship an fcontext rule for `/var/lib/kiri`. Fast-paths with a single
/// `lgetxattr` when the directory already holds the label.
pub fn ensure_ro_layer_label(path: &Path) {
    if !is_mounted() {
        return;
    }
    let Ok(path_c) = sys::cstr(path) else { return };
    let mut buf = [0u8; 256];
    // SAFETY: valid C strings and writable stack buffer.
    let n = unsafe {
        libc::lgetxattr(
            path_c.as_ptr(),
            XATTR_SELINUX.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n > 0 {
        let end = (n as usize).min(buf.len());
        let cur = std::str::from_utf8(&buf[..end]).unwrap_or("").trim_end_matches('\0');
        if cur == RO_LAYER_LABEL || cur.split(':').nth(2) == Some("container_ro_file_t") {
            return;
        }
    }
    // Probe the layer root first; if the filesystem or container namespace
    // denies writing SELinux xattrs, do not walk the entire tree on every start.
    let Ok(label_c) = CString::new(RO_LAYER_LABEL) else { return };
    // SAFETY: valid C strings for lsetxattr(2).
    if unsafe {
        libc::lsetxattr(
            path_c.as_ptr(),
            XATTR_SELINUX.as_ptr(),
            label_c.as_ptr().cast(),
            label_c.as_bytes_with_nul().len(),
            0,
        )
    } != 0
    {
        return;
    }
    let _ = relabel_tree(path, RO_LAYER_LABEL);
}

/// Which procfs attribute file to write, and the context payload.
/// `now`: switch immediately (`current`, for `--init` PID 1 before fork);
/// otherwise switch at the next `execve` (`exec`).
pub fn request(label: &str, now: bool) -> (&'static str, &[u8]) {
    if now { ("current", label.as_bytes()) } else { ("exec", label.as_bytes()) }
}

/// Opens a thread attribute file strictly inside procfs without crossing any
/// mount boundary or following any symlink (blocks CVE-2025-52881 bind-mount
/// redirection over `/proc/thread-self/attr/*`).
fn open_proc_attr(rel: &str) -> io::Result<fs::File> {
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};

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
    Ok(unsafe { fs::File::from_raw_fd(fd as RawFd) })
}

/// Asks the kernel to transition this thread to `label` (see [`request`]).
/// Opens `{pid}/task/{tid}/attr/...` via `openat2(RESOLVE_BENEATH|RESOLVE_NO_XDEV|
/// RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` and verifies `PROC_SUPER_MAGIC`
/// so neither a volume nor a bind-mounted procfs file can redirect the write.
pub fn apply(label: &str, now: bool) -> io::Result<()> {
    if !valid_context(label) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SELinux context {label:?}")));
    }
    let (file, bytes) = request(label, now);
    // SAFETY: getpid and gettid have no preconditions.
    let pid = unsafe { libc::getpid() };
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    let mut f = match open_proc_attr(&format!("{pid}/task/{tid}/attr/selinux/{file}")) {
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
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the SELinux attribute file is not on procfs",
        ));
    }
    f.write_all(bytes)
}

fn lexical_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    let mut is_abs = false;
    for c in path.components() {
        match c {
            Component::RootDir => {
                is_abs = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !is_abs {
                    parts.push(c);
                }
            }
            Component::Normal(_) | Component::Prefix(_) => parts.push(c),
        }
    }
    let mut out = PathBuf::new();
    if is_abs {
        out.push("/");
    }
    for p in parts {
        out.push(p.as_os_str());
    }
    out
}

fn resolve_deepest(path: &Path) -> PathBuf {
    let cur = lexical_clean(path);
    let mut prefix = cur.clone();
    let mut tail = Vec::new();
    while prefix != Path::new("/") {
        if fs::symlink_metadata(&prefix).is_ok() {
            break;
        }
        let Some(name) = prefix.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        tail.push(name);
        if !prefix.pop() {
            break;
        }
    }
    match fs::canonicalize(&prefix) {
        Ok(mut real) => {
            for comp in tail.into_iter().rev() {
                real.push(comp);
            }
            real
        }
        Err(_) => cur,
    }
}

fn is_forbidden_path(p: &Path) -> bool {
    p.to_str().is_some_and(|s| FORBIDDEN_RELABEL_PATHS.contains(&s))
}

/// Defense-in-depth check refusing `/` and top-level system directories before relabelling.
pub fn check_relabel_path(path: &Path) -> io::Result<()> {
    check_relabel_path_in(path, Path::new("/"))
}

pub fn check_relabel_path_in(path: &Path, root: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("SELinux relabel path {} must be absolute", path.display()),
        ));
    }
    let deny = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SELinux relabelling of {} is not allowed", path.display()),
        )
    };
    let base = if root == Path::new("/") {
        PathBuf::from("/")
    } else {
        fs::canonicalize(root).unwrap_or_else(|_| lexical_clean(root))
    };
    let rel_input = if base == Path::new("/") {
        lexical_clean(path)
    } else {
        let norm = lexical_clean(path);
        match norm.strip_prefix(&base) {
            Ok(s) => Path::new("/").join(s),
            Err(_) => norm,
        }
    };
    if is_forbidden_path(&rel_input) {
        return Err(deny());
    }
    let resolved = resolve_deepest(path);
    let rel_resolved = if base == Path::new("/") {
        resolved
    } else if let Ok(s) = resolved.strip_prefix(&base) {
        Path::new("/").join(s)
    } else {
        return Err(deny());
    };
    if is_forbidden_path(&rel_resolved) {
        return Err(deny());
    }
    Ok(())
}

fn same_xattr_value(raw: &[u8], want: &[u8]) -> bool {
    let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
    trimmed == want
}

fn fsetxattr_if_needed(fd: RawFd, attr: &CStr, label: &str) -> io::Result<()> {
    let want = label.as_bytes();
    let mut cur = [0u8; 256];
    // SAFETY: reads at most `cur.len()` bytes from an open descriptor we own.
    let n = unsafe { libc::fgetxattr(fd, attr.as_ptr(), cur.as_mut_ptr().cast(), cur.len()) };
    if n >= 0 && (n as usize) <= cur.len() && same_xattr_value(&cur[..n as usize], want) {
        return Ok(());
    }
    // SAFETY: sets extended attribute on an open descriptor we own.
    if unsafe { libc::fsetxattr(fd, attr.as_ptr(), want.as_ptr().cast(), want.len(), 0) } == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::ENOENT | libc::EROFS) => Ok(()),
        _ => Err(e),
    }
}

fn lsetxattr_if_needed(path: &CStr, attr: &CStr, label: &str, is_symlink: bool) -> io::Result<()> {
    let want = label.as_bytes();
    let mut cur = [0u8; 256];
    // SAFETY: `lgetxattr` does not follow the final component if it is a symlink.
    let n = unsafe { libc::lgetxattr(path.as_ptr(), attr.as_ptr(), cur.as_mut_ptr().cast(), cur.len()) };
    if n >= 0 && (n as usize) <= cur.len() && same_xattr_value(&cur[..n as usize], want) {
        return Ok(());
    }
    // SAFETY: `lsetxattr` writes to the target entry without following a final symlink.
    if unsafe { libc::lsetxattr(path.as_ptr(), attr.as_ptr(), want.as_ptr().cast(), want.len(), 0) } == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::ENOENT | libc::EROFS) => Ok(()),
        Some(libc::EPERM) if is_symlink => Ok(()),
        _ => Err(e),
    }
}

/// Sets `security.selinux` on a single entry (without following a symlink).
pub fn set_file_label(path: &CStr, label: &str) -> io::Result<()> {
    if !valid_context(label) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SELinux context {label:?}")));
    }
    lsetxattr_if_needed(path, XATTR_SELINUX, label, false)
}

fn open_dir_nofollow(dirfd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: valid NUL-terminated path; `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
    // refuses symlinks and non-directories atomically.
    let fd = unsafe {
        libc::openat(
            dirfd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat_nofollow(dirfd: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fstatat` with `AT_SYMLINK_NOFOLLOW` fills `st` without following `name`.
    if unsafe { libc::fstatat(dirfd, name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded.
    Ok(unsafe { st.assume_init() })
}

/// Recursively (iteratively, without call-stack growth) relabels `path` with
/// `security.selinux = label`, never following symlinks and skipping inodes
/// that already hold `label`.
pub fn relabel_tree(path: &Path, label: &str) -> io::Result<()> {
    relabel_tree_with(path, XATTR_SELINUX, label, Path::new("/"))
}

pub fn relabel_tree_with(path: &Path, attr: &CStr, label: &str, root: &Path) -> io::Result<()> {
    if !valid_context(label) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SELinux context {label:?}")));
    }
    check_relabel_path_in(path, root)?;
    let meta = fs::symlink_metadata(path)?;
    // When the top-level bind-mount source itself is a host symlink (e.g.
    // `/tmp/link -> /tmp/dir`), resolve the mount source just as `mount(MS_BIND)`
    // does and re-check the resolved target against forbidden roots, while still
    // never following any symlinks *inside* the mounted tree.
    let target_buf;
    let (target, meta) = if meta.file_type().is_symlink() {
        match fs::canonicalize(path) {
            Ok(resolved) => {
                check_relabel_path_in(&resolved, root)?;
                let target_meta = fs::symlink_metadata(&resolved)?;
                target_buf = resolved;
                (target_buf.as_path(), target_meta)
            }
            Err(_) => {
                let path_c = sys::cstr(path)?;
                return lsetxattr_if_needed(&path_c, attr, label, true);
            }
        }
    } else {
        (path, meta)
    };
    let path_c = sys::cstr(target)?;
    if !meta.file_type().is_dir() {
        return lsetxattr_if_needed(&path_c, attr, label, meta.file_type().is_symlink());
    }

    let top_fd = open_dir_nofollow(libc::AT_FDCWD, &path_c)?;
    let top_list = fs::read_dir(format!("/proc/self/fd/{}", top_fd.as_raw_fd()))?;
    let mut stack: Vec<(OwnedFd, fs::ReadDir)> = vec![(top_fd, top_list)];

    while let Some((dir_fd, list)) = stack.last_mut() {
        let Some(next) = list.next() else {
            let (done_fd, _) = stack.pop().unwrap();
            // Relabel each directory after its children so `path` itself is relabelled last.
            fsetxattr_if_needed(done_fd.as_raw_fd(), attr, label)?;
            continue;
        };
        let entry = match next {
            Ok(e) => e,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => return Err(e),
        };
        let fname = entry.file_name();
        let raw_bytes = fname.as_bytes();
        if raw_bytes.is_empty() || raw_bytes == b"." || raw_bytes == b".." || raw_bytes.contains(&b'/') {
            continue;
        }
        let Ok(name_c) = CString::new(raw_bytes) else { continue };
        let dfd = dir_fd.as_raw_fd();
        let st = match fstat_nofollow(dfd, &name_c) {
            Ok(st) => st,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => return Err(e),
        };
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFDIR {
            match open_dir_nofollow(dfd, &name_c) {
                Ok(sub_fd) => {
                    let sub_list = match fs::read_dir(format!("/proc/self/fd/{}", sub_fd.as_raw_fd())) {
                        Ok(rd) => rd,
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                        Err(e) => return Err(e),
                    };
                    stack.push((sub_fd, sub_list));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                    // Replaced by a symlink or regular file after fstatat: relabel without following.
                    let mut p = format!("/proc/self/fd/{dfd}/").into_bytes();
                    p.extend_from_slice(raw_bytes);
                    if let Ok(proc_entry) = CString::new(p) {
                        lsetxattr_if_needed(&proc_entry, attr, label, true)?;
                    }
                }
                Err(e) => return Err(e),
            }
        } else {
            // `/proc/self/fd/<dfd>/<name>` resolves `<dfd>` to the pinned open
            // directory and `lsetxattr` never follows the final `<name>` component.
            let mut p = format!("/proc/self/fd/{dfd}/").into_bytes();
            p.extend_from_slice(raw_bytes);
            let proc_entry = CString::new(p).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            lsetxattr_if_needed(&proc_entry, attr, label, kind == libc::S_IFLNK)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn context_validation_and_mount_option_formatting() {
        assert!(valid_context("system_u:system_r:container_t:s0"));
        assert!(valid_context("system_u:object_r:container_file_t:s0:c12,c34"));
        assert!(valid_context("unconfined_u:object_r:spc_t:s0-s0:c0.c1023"));

        for bad in [
            "",
            "container_t",
            "system_u:system_r:container_t",
            "system_u:system_r:container_t:s0\",ro",
            "system_u:system_r:container_t:s0,uid=0",
            "system_u:system_r:container_t,evil:s0",
            "system_u:system_r:container/t:s0",
            "system_u:system_r:container t:s0",
            "system_u:system_r:container_t:s0\n",
            "system_u:system_r:container_t:s0,",
            "system_u:system_r:svirt_lxc_net_t:s0,c4,c5",
            "system_u:system_r:container_t:s0:c2000",
            "system_u:system_r:container_t:s0:c10.c2",
        ] {
            assert!(!valid_context(bad), "{bad:?} must be rejected");
        }

        assert_eq!(
            append_context("mode=755,size=65536k", Some("system_u:object_r:container_file_t:s0:c1,c2")),
            "mode=755,size=65536k,context=\"system_u:object_r:container_file_t:s0:c1,c2\""
        );
        assert_eq!(
            append_context("", Some("system_u:object_r:container_file_t:s0")),
            "context=\"system_u:object_r:container_file_t:s0\""
        );
        assert_eq!(append_context("mode=1777", None), "mode=1777");
        assert_eq!(
            append_context("mode=1777,context=\"system_u:object_r:tmpfs_t:s0\"", Some("system_u:object_r:container_file_t:s0")),
            "mode=1777,context=\"system_u:object_r:tmpfs_t:s0\"",
            "do not duplicate an explicit context= option"
        );

        assert_eq!(
            request("system_u:system_r:container_t:s0:c1,c2", false),
            ("exec", b"system_u:system_r:container_t:s0:c1,c2".as_slice())
        );
        assert_eq!(
            request("system_u:system_r:container_t:s0:c1,c2", true),
            ("current", b"system_u:system_r:container_t:s0:c1,c2".as_slice())
        );
    }

    fn read_xattr(path: &Path, attr: &CStr) -> Option<String> {
        let c = sys::cstr(path).ok()?;
        let mut buf = [0u8; 256];
        let n = unsafe { libc::lgetxattr(c.as_ptr(), attr.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return None;
        }
        let raw = &buf[..n as usize];
        let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
        Some(String::from_utf8_lossy(trimmed).into_owned())
    }

    fn supports_user_xattr(dir: &Path) -> bool {
        let probe = dir.join(".xattr_probe");
        if fs::write(&probe, b"p").is_err() {
            return false;
        }
        let c = sys::cstr(&probe).unwrap();
        let attr = c"user.kiri_selinux_probe";
        let ok = unsafe { libc::lsetxattr(c.as_ptr(), attr.as_ptr(), b"1".as_ptr().cast(), 1, 0) == 0 };
        let _ = fs::remove_file(&probe);
        ok
    }

    #[test]
    fn relabel_tree_labels_nested_files_and_never_follows_symlinks_outside() {
        // Prefer /var/tmp (disk-backed ext4/xfs with user.* xattrs even when /tmp is tmpfs).
        let base_parent = if Path::new("/var/tmp").is_dir() {
            PathBuf::from("/var/tmp")
        } else {
            std::env::temp_dir()
        };
        let sandbox = base_parent.join(format!("kiri-init-relabel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sandbox);
        fs::create_dir_all(&sandbox).unwrap();

        // Pick an xattr namespace supported on this filesystem (`user.*` unprivileged on ext4/xfs,
        // or `security.kiri_test` when running as root on tmpfs).
        let attr: &CStr = if supports_user_xattr(&sandbox) {
            c"user.kiri_test_selinux"
        } else {
            c"security.kiri_test_selinux"
        };

        let fake_root = sandbox.join("fake_root");
        let outside_dir = fake_root.join("outside");
        let outside_file = outside_dir.join("secret.txt");
        let bind_dir = fake_root.join("srv/app");
        let sub_dir = bind_dir.join("nested/deep");
        let inside_file = sub_dir.join("data.txt");
        let single_file = fake_root.join("srv/single.conf");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(&outside_file, b"host-secret").unwrap();
        fs::write(&inside_file, b"container-data").unwrap();
        fs::write(&single_file, b"cfg=1").unwrap();

        // Seed initial xattr on outside targets so we can verify they are untouched.
        let outside_lbl = "system_u:object_r:etc_t:s0";
        let out_file_c = sys::cstr(&outside_file).unwrap();
        let out_dir_c = sys::cstr(&outside_dir).unwrap();
        assert_eq!(
            unsafe {
                libc::lsetxattr(
                    out_file_c.as_ptr(),
                    attr.as_ptr(),
                    outside_lbl.as_ptr().cast(),
                    outside_lbl.len(),
                    0,
                )
            },
            0,
            "filesystem at {} must support test xattr {:?}",
            sandbox.display(),
            attr
        );
        unsafe {
            libc::lsetxattr(
                out_dir_c.as_ptr(),
                attr.as_ptr(),
                outside_lbl.as_ptr().cast(),
                outside_lbl.len(),
                0,
            );
        }

        // Plant symlinks inside `bind_dir` pointing at `outside_file` and `outside_dir`, plus a dangling link.
        symlink(&outside_file, bind_dir.join("escape_file_link")).unwrap();
        symlink(&outside_dir, sub_dir.join("escape_dir_link")).unwrap();
        symlink("/nonexistent/nowhere", bind_dir.join("dangling_link")).unwrap();

        let container_lbl = "system_u:object_r:container_file_t:s0:c11,c22";
        relabel_tree_with(&bind_dir, attr, container_lbl, &fake_root).unwrap();
        relabel_tree_with(&single_file, attr, container_lbl, &fake_root).unwrap();

        // Inside directories and files received `container_lbl`.
        assert_eq!(read_xattr(&bind_dir, attr).as_deref(), Some(container_lbl));
        assert_eq!(read_xattr(&sub_dir, attr).as_deref(), Some(container_lbl));
        assert_eq!(read_xattr(&inside_file, attr).as_deref(), Some(container_lbl));
        assert_eq!(read_xattr(&single_file, attr).as_deref(), Some(container_lbl));

        // Second pass on an already-labelled tree is an idempotent no-op.
        relabel_tree_with(&bind_dir, attr, container_lbl, &fake_root).unwrap();

        // Outside file and directory pointed to by symlinks inside `bind_dir` were NOT modified!
        assert_eq!(
            read_xattr(&outside_file, attr).as_deref(),
            Some(outside_lbl),
            "symlink to outside file must never be followed during relabel_tree"
        );
        assert_eq!(
            read_xattr(&outside_dir, attr).as_deref(),
            Some(outside_lbl),
            "symlink to outside directory must never be traversed during relabel_tree"
        );

        // Top-level symlink pointing to an allowed directory relabels the target
        // tree (matching `mount(MS_BIND)`), while symlinks to dangerous roots are refused.
        let sym_target = fake_root.join("srv/sym_target");
        fs::create_dir_all(&sym_target).unwrap();
        fs::write(sym_target.join("flag.txt"), b"ok").unwrap();
        let sym_mount = fake_root.join("srv/sym_mount");
        symlink(&sym_target, &sym_mount).unwrap();
        relabel_tree_with(&sym_mount, attr, container_lbl, &fake_root).unwrap();
        assert_eq!(read_xattr(&sym_target, attr).as_deref(), Some(container_lbl));
        assert_eq!(read_xattr(&sym_target.join("flag.txt"), attr).as_deref(), Some(container_lbl));

        fs::create_dir_all(fake_root.join("etc")).unwrap();
        symlink(fake_root.join("etc"), fake_root.join("srv/link_to_etc")).unwrap();
        assert_eq!(
            relabel_tree_with(&fake_root, attr, container_lbl, &fake_root).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            relabel_tree_with(&fake_root.join("etc"), attr, container_lbl, &fake_root).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            relabel_tree_with(&fake_root.join("srv/link_to_etc"), attr, container_lbl, &fake_root)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let _ = fs::remove_dir_all(&sandbox);
    }
}

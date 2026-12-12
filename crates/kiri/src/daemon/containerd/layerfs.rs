//! Reading layer blobs on the host: their diffID (sha256 of the
//! uncompressed tar), and the two files a rootfs view holds (DESIGN.md
//! 2.4): the image's `/etc/passwd` and `/etc/group`, as its layers define
//! them, whiteouts honoured. Nothing here writes outside the view
//! directory it is given, and no name from a tar ever becomes a path.

use std::fs;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The most a layer may expand to while it is read (as the agent's cap).
fn expansion_cap(compressed: u64) -> u64 {
    compressed.saturating_mul(256).clamp(1 << 30, 64 << 30)
}

/// The largest /etc/passwd or /etc/group a view takes.
const MAX_ETC_FILE: u64 = 1 << 20;
/// Cumulative uncompressed byte budget across all uncached layers scanned for
/// an image's `/etc/{passwd,group}` view.
pub const MAX_IMAGE_ETC_SCAN_BYTES: u64 = 16 << 30;
/// Cap tar entries scanned in a single layer during `/etc` extraction.
const MAX_ETC_TAR_ENTRIES: usize = 500_000;

/// A reader that fails once more than `left` bytes have come through, and
/// tracks total bytes read in a shared counter.
struct Capped<R> {
    inner: R,
    left: u64,
    read: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.left = self.left.checked_sub(n as u64).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "layer expands too far"))?;
        self.read.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
}

/// A layer blob's tar stream, decompressed as its first bytes say (gzip,
/// zstd, or none), capped. The engine's own decoders, as the guest's: every
/// zstd frame and gzip member, with their checks.
pub fn open(blob: &Path) -> io::Result<Box<dyn Read>> {
    open_with_budget(blob, u64::MAX).map(|(r, _)| r)
}

fn open_with_budget(blob: &Path, stack_budget: u64) -> io::Result<(Box<dyn Read>, std::sync::Arc<std::sync::atomic::AtomicU64>)> {
    let format = kiri_image::diffid::sniff(blob)?;
    let file = fs::File::open(blob)?;
    let size = file.metadata()?.len();
    let r = BufReader::with_capacity(256 * 1024, file);
    let left = expansion_cap(size).min(stack_budget);
    let read = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    Ok((Box::new(Capped { inner: kiri_zstd::tar_reader(format, r), left, read: read.clone() }), read))
}

/// `sha256:<hex>` of the blob's uncompressed tar (the store's
/// `diff_id` is the one the engine uses; this checks `open`).
#[cfg(test)]
pub fn diff_id(blob: &Path) -> io::Result<String> {
    let mut r = open(blob)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("sha256:{}", hex(&h.finalize())))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The chainID of a stack of diffIDs, bottom first (OCI image-spec):
/// chainID(L0) = diffID(L0); chainID(Ln) = sha256(chainID(Ln-1) + " " + diffID(Ln)).
#[cfg(test)]
pub fn chain_id(diff_ids: &[String]) -> Option<String> {
    let mut it = diff_ids.iter();
    let mut chain = it.next()?.clone();
    for d in it {
        chain = chain_next(&chain, d);
    }
    Some(chain)
}

pub fn chain_next(parent: &str, diff_id: &str) -> String {
    format!("sha256:{}", hex(&Sha256::digest(format!("{parent} {diff_id}").as_bytes())))
}

/// What one layer says about /etc/passwd and /etc/group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EtcLayer {
    /// Content it gives each file, if it has one.
    pub passwd: Option<Vec<u8>>,
    pub group: Option<Vec<u8>>,
    /// It hides what the layers below have for each (whiteout, opaque
    /// /etc or /, or /etc replaced by a non-directory).
    pub hides_passwd: bool,
    pub hides_group: bool,
    /// The size of the file it gives each, kept even when too big to hold.
    pub passwd_size: u64,
    pub group_size: u64,
}

/// A tar member's path as normalised parts, or None if it climbs out.
fn parts(p: &Path) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for c in p.components() {
        match c {
            std::path::Component::Normal(n) => out.push(n.to_str()?.to_owned()),
            std::path::Component::CurDir | std::path::Component::RootDir => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Reads one layer's /etc/passwd and /etc/group story.
#[cfg_attr(not(test), allow(dead_code))]
pub fn etc_layer(blob: &Path) -> io::Result<EtcLayer> {
    let mut budget = u64::MAX;
    etc_layer_bounded(blob, &mut budget)
}

/// Reads one layer's /etc/passwd and /etc/group story while deducting decoded
/// bytes from a cumulative per-image `budget` and capping tar entry count.
pub fn etc_layer_bounded(blob: &Path, budget: &mut u64) -> io::Result<EtcLayer> {
    let mut out = EtcLayer::default();
    let (reader, read_counter) = open_with_budget(blob, *budget)?;
    let mut archive = tar::Archive::new(reader);
    let mut entries = 0usize;
    let res = (|| -> io::Result<()> {
        for entry in archive.entries()? {
            entries += 1;
            if entries > MAX_ETC_TAR_ENTRIES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "layer exceeds maximum tar entry count"));
            }
            let mut entry = entry?;
            let Some(p) = parts(&entry.path()?) else { continue };
            let names: Vec<&str> = p.iter().map(String::as_str).collect();
            let kind = entry.header().entry_type();
            match names.as_slice() {
                // An opaque root or /etc, or /etc whited out: the lower ones go.
                [".wh..wh..opq"] | ["etc", ".wh..wh..opq"] | [".wh.etc"] => {
                    out.hides_passwd = true;
                    out.hides_group = true;
                }
                // /etc made something other than a directory.
                ["etc"] if !kind.is_dir() => {
                    out.hides_passwd = true;
                    out.hides_group = true;
                    out.passwd = None;
                    out.group = None;
                    out.passwd_size = 0;
                    out.group_size = 0;
                }
                ["etc", ".wh.passwd"] => (out.hides_passwd, out.passwd_size) = (true, 0),
                ["etc", ".wh.group"] => (out.hides_group, out.group_size) = (true, 0),
                ["etc", f @ ("passwd" | "group")] => {
                    let size = if kind.is_file() { entry.size() } else { 0 };
                    *(if *f == "passwd" { &mut out.passwd_size } else { &mut out.group_size }) = size;
                    let slot = if *f == "passwd" { &mut out.passwd } else { &mut out.group };
                    if kind.is_file() && entry.size() <= MAX_ETC_FILE {
                        let mut data = Vec::with_capacity(entry.size() as usize);
                        (&mut entry).take(MAX_ETC_FILE).read_to_end(&mut data)?;
                        *slot = Some(data);
                    } else {
                        // A link or something huge: not a file a view can hold.
                        *slot = None;
                    }
                    if *f == "passwd" {
                        out.hides_passwd = true;
                    } else {
                        out.hides_group = true;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })();
    let spent = read_counter.load(std::sync::atomic::Ordering::Relaxed);
    *budget = budget.saturating_sub(spent);
    res?;
    Ok(out)
}

/// The largest /etc/passwd or /etc/group a container may have: containerd's
/// cap on user database files (GHSA-jpcc-p29g-p8mq), and the guest's.
pub const MAX_USER_DB: u64 = 10 << 20;

/// The image's /etc/passwd or /etc/group (by name) and its size when it is
/// over [`MAX_USER_DB`], from its layers bottom first.
pub fn oversized_user_db(layers: &[EtcLayer]) -> Option<(&'static str, u64)> {
    let (mut passwd, mut group) = (0, 0);
    for l in layers {
        if l.hides_passwd {
            passwd = l.passwd_size;
        }
        if l.hides_group {
            group = l.group_size;
        }
    }
    [("/etc/passwd", passwd), ("/etc/group", group)].into_iter().find(|(_, n)| *n > MAX_USER_DB)
}

/// Merges layers bottom first into (passwd, group).
pub fn merge(layers: &[EtcLayer]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let (mut passwd, mut group) = (None, None);
    for l in layers {
        if l.hides_passwd {
            passwd = l.passwd.clone();
        }
        if l.hides_group {
            group = l.group.clone();
        }
    }
    (passwd, group)
}

/// Writes a view at `dir` (which must not exist): `etc/passwd`,
/// `etc/group` (those the image has) and `etc/.kiri-view`; files 0400,
/// directories 0500. Built beside it and renamed into place.
pub fn write_view(dir: &Path, passwd: Option<&[u8]>, group: Option<&[u8]>) -> io::Result<()> {
    let parent = dir.parent().ok_or_else(|| io::Error::other("view without parent"))?;
    fs::create_dir_all(parent)?;
    let name = dir.file_name().and_then(|n| n.to_str()).ok_or_else(|| io::Error::other("bad view name"))?;
    let tmp: PathBuf = parent.join(format!(".{name}.tmp"));
    let _ = remove_view(&tmp);
    let etc = tmp.join("etc");
    fs::create_dir_all(&etc)?;
    for (f, data) in [("passwd", passwd), ("group", group), (".kiri-view", Some(&b""[..]))] {
        if let Some(d) = data {
            fs::write(etc.join(f), d)?;
            set_mode(&etc.join(f), 0o400)?;
        }
    }
    set_mode(&etc, 0o500)?;
    fs::rename(&tmp, dir)?;
    set_mode(dir, 0o500)
}

/// An empty writable directory: what an unpacker's extraction snapshot
/// mounts. The client never writes to it (Kiri applies layers itself).
pub fn write_placeholder(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    set_mode(dir, 0o700)
}

/// Removes a view or placeholder, its read-only modes notwithstanding.
/// Its namespace's directory stays until the namespace is deleted
/// (`remove_namespace`): a client inside the engine reads views over the
/// VM's file share, which for about a second still knows a directory
/// removed and made again by its old identity, and finds nothing in it.
pub fn remove_view(dir: &Path) -> io::Result<()> {
    if fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    // Through descriptors that follow no symlink: a peer that owns the
    // view could have put one at `etc` (or the view itself) to make root
    // chmod a path of its choosing.
    if let Ok(d) = open_dir_nofollow(None, dir) {
        // SAFETY: fchmod on a directory descriptor we hold.
        unsafe { libc::fchmod(std::os::fd::AsRawFd::as_raw_fd(&d), 0o700) };
        if let Ok(etc) = open_dir_nofollow(Some(&d), Path::new("etc")) {
            // SAFETY: as above.
            unsafe { libc::fchmod(std::os::fd::AsRawFd::as_raw_fd(&etc), 0o700) };
        }
    }
    fs::remove_dir_all(dir)
}

/// A directory, opened without following a symlink at its last component
/// (relative to `at` when given: one component, so none is followed).
#[cfg(unix)]
pub fn open_dir_nofollow(at: Option<&std::os::fd::OwnedFd>, p: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let base = at.map_or(libc::AT_FDCWD, |f| f.as_raw_fd());
    // SAFETY: openat with a NUL-terminated path; the result is checked.
    let fd = unsafe { libc::openat(base, c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor we just opened and own.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Removes a namespace's (empty) view directory, as the namespace goes.
pub fn remove_namespace(root: &Path, ns: &str) {
    let _ = fs::remove_dir(root.join(ns));
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_a_view_chmods_no_symlink_target() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("view-symlink");
        let target = root.join("victim");
        fs::create_dir_all(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let view = root.join("view");
        fs::create_dir_all(&view).unwrap();
        std::os::unix::fs::symlink(&target, view.join("etc")).unwrap();
        remove_view(&view).unwrap();
        assert!(!view.exists());
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o755, "remove_view followed the peer's symlink");
        let _ = fs::remove_dir_all(&root);
    }

    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            // Written raw: the builder refuses names with `..`, which a
            // hostile layer has.
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-layerfs-{name}-{}", std::process::id()));
        let _ = remove_view(&d);
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn chain_ids_follow_the_image_spec() {
        let a = "sha256:aa".to_owned();
        let b = "sha256:bb".to_owned();
        assert_eq!(chain_id(std::slice::from_ref(&a)).unwrap(), a);
        let want = format!("sha256:{}", hex(&Sha256::digest(b"sha256:aa sha256:bb")));
        assert_eq!(chain_id(&[a, b]).unwrap(), want);
        assert_eq!(chain_id(&[]), None);
    }

    #[test]
    fn diff_id_is_the_uncompressed_tar_hash() {
        let d = scratch("diffid");
        let tar = tar_of(&[("etc/passwd", b"root:x:0:0::/root:/bin/sh\n")]);
        let want = format!("sha256:{}", hex(&Sha256::digest(&tar)));
        fs::write(d.join("plain"), &tar).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut gz, &tar).unwrap();
        fs::write(d.join("gz"), gz.finish().unwrap()).unwrap();
        assert_eq!(diff_id(&d.join("plain")).unwrap(), want);
        assert_eq!(diff_id(&d.join("gz")).unwrap(), want);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn oversized_user_databases() {
        let d = scratch("bigetc");
        let big = vec![b'x'; (MAX_USER_DB + 1) as usize];
        fs::write(d.join("l0"), tar_of(&[("etc/passwd", b"root:x:0:0\n"), ("etc/group", &big)])).unwrap();
        fs::write(d.join("l1"), tar_of(&[("etc/.wh.group", b"")])).unwrap();
        let l0 = etc_layer(&d.join("l0")).unwrap();
        let l1 = etc_layer(&d.join("l1")).unwrap();
        assert_eq!(l0.group, None);
        assert_eq!(oversized_user_db(std::slice::from_ref(&l0)), Some(("/etc/group", MAX_USER_DB + 1)));
        // A layer above that removes it leaves nothing to refuse.
        assert_eq!(oversized_user_db(&[l0, l1]), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn views_honour_whiteouts_and_ignore_escapes() {
        let d = scratch("etc");
        let l0 = tar_of(&[("etc/passwd", b"root:x:0:0\n"), ("etc/group", b"root:x:0:\n")]);
        let l1 = tar_of(&[("./etc/passwd", b"root:x:0:0\nnobody:x:65534:65534\n"), ("etc/.wh.group", b"")]);
        let l2 = tar_of(&[("../etc/passwd", b"evil"), ("x/../../etc/group", b"evil")]);
        for (n, t) in [("l0", &l0), ("l1", &l1), ("l2", &l2)] {
            fs::write(d.join(n), t).unwrap();
        }
        let layers: Vec<EtcLayer> = ["l0", "l1", "l2"].iter().map(|n| etc_layer(&d.join(n)).unwrap()).collect();
        let (passwd, group) = merge(&layers);
        assert_eq!(passwd.as_deref(), Some(&b"root:x:0:0\nnobody:x:65534:65534\n"[..]));
        assert_eq!(group, None);
        let view = d.join("view");
        write_view(&view, passwd.as_deref(), group.as_deref()).unwrap();
        assert!(view.join("etc/.kiri-view").exists());
        assert!(!view.join("etc/group").exists());
        remove_view(&view).unwrap();
        assert!(!view.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn opaque_etc_hides_lower_files() {
        let d = scratch("opq");
        fs::write(d.join("l0"), tar_of(&[("etc/passwd", b"a"), ("etc/group", b"b")])).unwrap();
        fs::write(d.join("l1"), tar_of(&[("etc/.wh..wh..opq", b""), ("etc/group", b"c")])).unwrap();
        let layers: Vec<EtcLayer> = ["l0", "l1"].iter().map(|n| etc_layer(&d.join(n)).unwrap()).collect();
        assert_eq!(merge(&layers), (None, Some(b"c".to_vec())));
        let _ = fs::remove_dir_all(&d);
    }
}

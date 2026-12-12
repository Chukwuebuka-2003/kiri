//! The guest's layer store: compressed layer blobs arrive from the host over
//! vsock and are unpacked once into `layers/<hex>/`, ready to be stacked by
//! overlayfs. A layer directory only appears, by rename, once it is complete,
//! and is only used once `<hex>.done` beside it says its files are on disk:
//! a VM that stops before the guest flushes can keep a layer's names but
//! lose its contents, leaving every file empty.

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use kiri_proto::{LayerBegin, LayerFormat, UnpackMeter};
use sha2::{Digest, Sha256};

use super::{inroot, sys};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub unpacked_bytes: u64,
    pub elapsed_ns: u64,
    pub diff_id: String,
}

pub fn hex(digest: &str) -> io::Result<&str> {
    let h = digest.strip_prefix("sha256:").unwrap_or(digest);
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad layer digest {digest}")));
    }
    Ok(h)
}

pub fn dir(root: &Path, digest: &str) -> io::Result<PathBuf> {
    Ok(root.join(hex(digest)?))
}

fn marker(root: &Path, digest: &str) -> io::Result<PathBuf> {
    Ok(root.join(format!("{}.done", hex(digest)?)))
}

fn staging_marker(root: &Path, digest: &str) -> io::Result<PathBuf> {
    Ok(root.join(format!("{}.staging", hex(digest)?)))
}

pub fn present(root: &Path, digest: &str) -> bool {
    dir(root, digest).is_ok_and(|d| d.is_dir())
        && (marker(root, digest).is_ok_and(|m| m.is_file()) || staging_marker(root, digest).is_ok_and(|m| m.is_file()))
}

/// A new folder beside the store to unpack the layer `digest` into:
/// `.tmp-<hex>-<pid>-<random>`, made with mkdir (which fails on anything
/// already there, a link included), so no other process can guess the name
/// ahead or have one ready there. `retain` clears what a cut-short unpack
/// leaves (`.tmp-*`).
fn fresh_tmp(root: &Path, digest: &str) -> io::Result<PathBuf> {
    fresh_tmp_for_size(root, digest, 0)
}

fn fresh_tmp_for_size(root: &Path, digest: &str, compressed_bytes: u64) -> io::Result<PathBuf> {
    let h = hex(digest)?;
    if let Err(e) = fs::create_dir_all(root) {
        if super::rmtree::is_enospc(&e) && super::rmtree::drain_trash_for_space(root, 0, true) {
            fs::create_dir_all(root)?;
        } else {
            return Err(e);
        }
    }
    let min_avail = compressed_bytes
        .saturating_mul(4)
        .max(super::rmtree::LOW_SPACE_TRASH_THRESHOLD);
    super::rmtree::drain_trash_for_space(root, min_avail, false);
    for _ in 0..16 {
        let mut r = [0u8; 8];
        // SAFETY: getrandom fills at most `r.len()` bytes of `r`.
        if unsafe { libc::getrandom(r.as_mut_ptr().cast(), r.len(), 0) } != r.len() as isize {
            return Err(io::Error::last_os_error());
        }
        let tmp = root.join(format!(".tmp-{h}-{}-{:016x}", std::process::id(), u64::from_ne_bytes(r)));
        match fs::create_dir(&tmp) {
            Ok(()) => return Ok(tmp),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) if super::rmtree::is_enospc(&e) && super::rmtree::drain_trash_for_space(root, 0, true) => {
                fs::create_dir(&tmp)?;
                return Ok(tmp);
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free temporary layer folder"))
}

/// Parses an uncompressed `sha256:<64 lowercase hex>` diff_id line from a
/// `.done` or `.staging` marker file.
pub fn parse_recorded_diff_id(raw: &str) -> Option<String> {
    let trimmed = raw.lines().next().unwrap_or("").trim();
    let hex = trimmed.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| trimmed.to_owned())
}

/// Returns the verified uncompressed `sha256:<64 lowercase hex>` diff_id stored
/// in `<hex>.done`, or `None` if the layer is absent or its marker predates
/// protocol 14.
pub fn recorded_diff_id(root: &Path, digest: &str) -> Option<String> {
    if !present(root, digest) {
        return None;
    }
    let raw = fs::read_to_string(marker(root, digest).ok()?)
        .ok()
        .or_else(|| fs::read_to_string(staging_marker(root, digest).ok()?).ok())?;
    parse_recorded_diff_id(&raw)
}

/// Scans `root` for committed `<hex>.done` layer markers, ignoring `.staging`,
/// `.tmp-*`, `.stale-*`, symlinks, and incomplete layers without a directory.
/// Returns sorted `(hex, diff_id, unpacked_bytes)` entries where `diff_id` is
/// empty if the `.done` marker has no verified `sha256:<64 hex>` diff_id.
pub fn inventory(root: &Path) -> io::Result<Vec<(String, String, u64)>> {
    let read = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut entries = Vec::new();
    for entry in read {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else { continue };
        let Some(h) = name.strip_suffix(".done") else { continue };
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let done_path = entry.path();
        let Ok(done_meta) = fs::symlink_metadata(&done_path) else { continue };
        if !done_meta.file_type().is_file() {
            continue;
        }
        let layer_dir = root.join(h);
        let Ok(dir_meta) = fs::symlink_metadata(&layer_dir) else { continue };
        if !dir_meta.file_type().is_dir() {
            continue;
        }
        let raw = match fs::read_to_string(&done_path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let diff_id = parse_recorded_diff_id(&raw).unwrap_or_default();
        let unpacked_bytes = layer_disk_usage(&layer_dir);
        entries.push((h.to_owned(), diff_id, unpacked_bytes));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Disk bytes allocated under `root` on `root`'s own filesystem, deduplicating
/// hard links and never following symbolic links.
fn layer_disk_usage(root: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let Ok(top) = fs::symlink_metadata(root) else { return 0 };
    if !top.file_type().is_dir() {
        return 0;
    }
    let dev = top.dev();
    let mut seen = std::collections::HashSet::new();
    let mut total = top.blocks().saturating_mul(512);
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else { continue };
        for entry in read.flatten() {
            let path = entry.path();
            let Ok(m) = fs::symlink_metadata(&path) else { continue };
            if m.dev() != dev {
                continue;
            }
            if m.nlink() > 1 && !m.file_type().is_dir() && !seen.insert(m.ino()) {
                continue;
            }
            total = total.saturating_add(m.blocks().saturating_mul(512));
            if m.file_type().is_dir() {
                stack.push(path);
            }
        }
    }
    total
}

/// Reads exactly `begin.size` bytes of blob from `stream` and unpacks them.
/// The stream stays in sync even if unpacking fails part-way.
pub fn receive(stream: &mut impl Read, begin: &LayerBegin<'_>, root: &Path) -> io::Result<Stored> {
    let started = Instant::now();
    let final_dir = dir(root, begin.digest)?;
    let tmp = fresh_tmp_for_size(root, begin.digest, begin.size)?;

    let mut limited = stream.take(begin.size);
    let result = unpack(&mut limited, &tmp);
    // Whatever happened, consume the rest of the blob so the next frame lines up.
    io::copy(&mut limited, &mut io::sink())?;

    match result.and_then(|(unpacked_bytes, diff_id)| install(root, begin.digest, &diff_id, &tmp, &final_dir).map(|()| (unpacked_bytes, diff_id))) {
        Ok((unpacked_bytes, diff_id)) => Ok(Stored { unpacked_bytes, elapsed_ns: started.elapsed().as_nanos() as u64, diff_id }),
        Err(e) => {
            let _ = super::rmtree::remove_tree(&tmp);
            if super::rmtree::is_enospc(&e) {
                super::rmtree::drain_trash_for_space(root, 0, true);
            }
            Err(e)
        }
    }
}

/// A folder that already holds the layer `digest` unpacked (a build step's
/// writable folder, whose whiteouts are already overlayfs's) becomes that
/// layer, by rename. Nothing to do if the layer is there already.
#[allow(dead_code)]
pub fn adopt(root: &Path, digest: &str, folder: &Path) -> io::Result<()> {
    adopt_opts(root, digest, folder, true)
}

pub fn adopt_opts(root: &Path, digest: &str, folder: &Path, sync: bool) -> io::Result<()> {
    let final_dir = dir(root, digest)?;
    let diff_id = format!("sha256:{}", hex(digest)?.to_ascii_lowercase());
    install_opts(root, digest, &diff_id, folder, &final_dir, sync)
}

/// Hashes what is read through it.
struct Hashing<R> {
    inner: R,
    hash: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

fn digest_of(h: Sha256) -> String {
    hex_lower(&h.finalize())
}

/// A layer unpacked as its blob arrives (`copy_op::LAYER_UNPACK`), into a
/// folder of its own beside the store, not yet a layer. One pass: the
/// blob's bytes are hashed, inflated, the tar hashed and unpacked. The
/// blob must hash to `digest`; the tar's digest (its diff_id) is returned
/// for the caller to check against the image's config before it
/// [`keep`]s the folder.
pub fn unpack_streamed(blob: &mut impl Read, digest: &str, _media_type: &str, root: &Path) -> io::Result<(String, PathBuf, Stored)> {
    let started = Instant::now();
    let tmp = fresh_tmp(root, digest)?;
    let result = (|| {
        let mut blob = Hashing { inner: blob, hash: Sha256::new() };
        let (n, diff_id) = unpack(&mut blob, &tmp)?;
        io::copy(&mut blob, &mut io::sink())?;
        let got = digest_of(blob.hash);
        if got != digest {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("layer {digest} arrived as {got}")));
        }
        Ok((diff_id, n))
    })();
    match result {
        Ok((diff_id, unpacked_bytes)) => {
            let stored = Stored { unpacked_bytes, elapsed_ns: started.elapsed().as_nanos() as u64, diff_id: diff_id.clone() };
            Ok((diff_id, tmp, stored))
        }
        Err(e) => {
            let _ = super::rmtree::remove_tree(&tmp);
            if super::rmtree::is_enospc(&e) {
                super::rmtree::drain_trash_for_space(root, 0, true);
            }
            Err(e)
        }
    }
}

/// Makes a folder from [`unpack_streamed`] the layer `digest`, whose tar
/// the host checked to be `diff_id`: recorded in its marker, so a later
/// pull of the same blob is answered with it (see [`recorded_diff_id`]).
#[allow(dead_code)]
pub fn keep(root: &Path, digest: &str, folder: &Path, diff_id: &str) -> io::Result<()> {
    keep_opts(root, digest, folder, diff_id, true)
}

pub fn keep_opts(root: &Path, digest: &str, folder: &Path, diff_id: &str, sync: bool) -> io::Result<()> {
    install_opts(root, digest, diff_id, folder, &dir(root, digest)?, sync)
}

/// Writes `diff_id` into a whole layer's marker (by a rename, so the marker
/// is never seen half written).
pub fn record_diff_id(root: &Path, digest: &str, diff_id: &str) -> io::Result<()> {
    if !present(root, digest) || recorded_diff_id(root, digest).as_deref() == Some(diff_id) {
        return Ok(());
    }
    let m = marker(root, digest)?;
    let tmp = root.join(format!(".tmp-mark-{}-{}", hex(digest)?, std::process::id()));
    let mut f = fs::File::create(&tmp)?;
    io::Write::write_all(&mut f, diff_id.as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, &m)
}

/// The diff_id of a blob (its tar's digest), read whole without unpacking
/// it; the blob must hash to `digest`. For a layer already unpacked whose
/// marker records no diff_id: the host compares it with the image's config
/// as it compares a fresh unpack's.
pub fn diff_id_of(blob: &mut impl Read, digest: &str, _media_type: &str) -> io::Result<String> {
    let mut blob = Hashing { inner: blob, hash: Sha256::new() };
    let diff_id = {
        let mut buffered = BufReader::with_capacity(256 * 1024, &mut blob);
        let format = LayerFormat::sniff(buffered.fill_buf()?);
        let meter = UnpackMeter::new(format);
        let mut hasher = Sha256::new();
        let reader = kiri_zstd::tar_reader(format, Packed { inner: &mut buffered, meter: &meter });
        let mut hashed = HashedUnpack { inner: reader, meter: &meter, hasher: &mut hasher };
        io::copy(&mut hashed, &mut io::sink())?;
        hex_lower(&hasher.finalize())
    };
    io::copy(&mut blob, &mut io::sink())?;
    let got = digest_of(blob.hash);
    if got != digest {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("layer {digest} arrived as {got}")));
    }
    Ok(diff_id)
}

/// Puts an unpacked layer in place: its files reach the disk first, then
/// the directory is renamed in, then the marker records its `diff_id` and says
/// it is whole. When `sync` is false, writes `<hex>.staging` without `syncfs`
/// so [`sync_and_promote`] can flush all build layers once before image commit
/// (a crash before commit leaves no `.done` marker, so [`retain`] sweeps it).
fn install(root: &Path, digest: &str, diff_id: &str, tmp: &Path, final_dir: &Path) -> io::Result<()> {
    install_opts(root, digest, diff_id, tmp, final_dir, true)
}

fn install_opts(root: &Path, digest: &str, diff_id: &str, tmp: &Path, final_dir: &Path, sync: bool) -> io::Result<()> {
    if final_dir.is_dir() && marker(root, digest).is_ok_and(|m| m.is_file()) && recorded_diff_id(root, digest).as_deref() == Some(diff_id) {
        let _ = super::rmtree::remove_tree(tmp);
        return Ok(());
    }
    if !sync && present(root, digest) && recorded_diff_id(root, digest).as_deref() == Some(diff_id) {
        let _ = super::rmtree::remove_tree(tmp);
        return Ok(());
    }
    if sync {
        sync_fs(tmp)?;
    }
    super::selinux::ensure_ro_layer_label(tmp);
    let mark = if sync { marker(root, digest)? } else { staging_marker(root, digest)? };
    let _ = fs::remove_file(&mark);
    if final_dir.exists() {
        if !sync && final_dir == tmp {
            // Already in place.
        } else {
            // A copy without a matching marker was cut short or predates diff_id
            // verification. Moved aside rather than deleted here, which can take a
            // while; the next RetainLayers clears it.
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
            fs::rename(final_dir, root.join(format!(".stale-{}-{nanos}", hex(digest)?)))?;
            fs::rename(tmp, final_dir)?;
        }
    } else {
        fs::rename(tmp, final_dir)?;
    }
    let suffix = if sync { "done" } else { "staging" };
    let tmp_mark = root.join(format!(".tmp-{}.{suffix}", hex(digest)?));
    {
        let mut f = fs::File::create(&tmp_mark)?;
        if sync {
            f.write_all(diff_id.as_bytes())?;
            f.sync_all()?;
        } else {
            // `install_opts(..., false)` runs in a forked `copy` child of the
            // single-threaded `kiri-init` agent: record the parent agent's PID
            // so live `RetainLayers` during this agent session preserves active
            // in-flight build layers while a restarted agent sweeps leftovers.
            let owner_pid = unsafe { libc::getppid() };
            write!(f, "{diff_id}\n{owner_pid}\n")?;
        }
    }
    fs::rename(&tmp_mark, &mark)?;
    if sync {
        fs::File::open(root)?.sync_all()?;
    }
    Ok(())
}

/// Commits staged build layers (`+digest`) with a single `syncfs` durability
/// barrier and removes ephemeral builder layers (`-digest`).
///
/// Ephemeral layers (`-digest`) are unlinked *before* `sync_fs(root)` so the
/// kernel discards their unlinked dirty page-cache buffers (e.g. `node_modules`
/// or Go build artifacts) in RAM without ever flushing them to physical disk.
/// Commits staged build layers (`+digest`) and moves ephemeral builder layers
/// (`-digest`) aside for deferred deletion after replying to the caller.
pub fn sync_and_promote<'a>(root: &Path, ops: impl Iterator<Item = &'a str>) -> io::Result<()> {
    let deferred = sync_and_promote_deferred(root, ops)?;
    for p in deferred {
        super::rmtree::remove_entry(&p);
    }
    Ok(())
}

/// Like [`sync_and_promote`], returning moved-aside `.stale-*` ephemeral
/// directories so a forked worker can reply to the daemon immediately and
/// unlink large builder trees (`node_modules`, Go caches) in the background.
pub fn sync_and_promote_deferred<'a>(root: &Path, ops: impl Iterator<Item = &'a str>) -> io::Result<Vec<PathBuf>> {
    let mut promote = Vec::new();
    let mut remove = Vec::new();
    for item in ops {
        if let Some(d) = item.strip_prefix('+') {
            promote.push(d);
        } else if let Some(d) = item.strip_prefix('-') {
            remove.push(d);
        }
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut deferred = Vec::new();
    for (idx, d) in remove.into_iter().enumerate() {
        if let Ok(h) = hex(d) {
            let _ = fs::remove_file(root.join(format!("{h}.done")));
            let _ = fs::remove_file(root.join(format!("{h}.staging")));
            let src = root.join(h);
            if src.exists() {
                let stale = root.join(format!(".stale-{h}-{nanos}-{idx}"));
                if fs::rename(&src, &stale).is_ok() {
                    deferred.push(stale);
                } else {
                    deferred.push(src);
                }
            }
        }
    }
    if !promote.is_empty() && root.is_dir() {
        sync_promoted_layers(root, &promote)?;
        let mut promoted_any = false;
        for d in &promote {
            let done_mark = marker(root, d)?;
            let stage_mark = staging_marker(root, d)?;
            if done_mark.is_file() {
                let _ = fs::remove_file(&stage_mark);
                continue;
            }
            if stage_mark.is_file() {
                fs::rename(&stage_mark, &done_mark)?;
                promoted_any = true;
            }
        }
        if promoted_any {
            fs::File::open(root)?.sync_all()?;
        }
    }
    Ok(deferred)
}

/// Flushes promoted target layer directories individually when they contain at
/// most `MAX_SELECTIVE_SYNC_FILES` entries (avoiding whole-disk `syncfs(/)`
/// stalls from unrelated dirty pages on shared root filesystems), falling back
/// to `sync_fs(root)` for massive single-stage layers.
fn sync_promoted_layers(root: &Path, promote: &[&str]) -> io::Result<()> {
    const MAX_SELECTIVE_SYNC_FILES: usize = 4096;
    let mut dirs_to_walk = Vec::new();
    for d in promote {
        let stage_mark = staging_marker(root, d)?;
        if !stage_mark.is_file() {
            continue;
        }
        let p = dir(root, d)?;
        if p.is_dir() {
            dirs_to_walk.push(p);
        }
    }
    if dirs_to_walk.is_empty() {
        return Ok(());
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut stack = dirs_to_walk;
    while let Some(cur) = stack.pop() {
        if files.len() + dirs.len() > MAX_SELECTIVE_SYNC_FILES {
            return sync_fs(root);
        }
        let entries = match fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(_) => return sync_fs(root),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => return sync_fs(root),
            };
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => return sync_fs(root),
            };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                files.push(entry.path());
            }
            if files.len() + dirs.len() > MAX_SELECTIVE_SYNC_FILES {
                return sync_fs(root);
            }
        }
        dirs.push(cur);
    }
    for f in &files {
        if let Ok(fd) = fs::File::open(f) {
            let _ = fd.sync_data();
        }
    }
    for d in dirs.iter().rev() {
        if let Ok(fd) = fs::File::open(d) {
            let _ = fd.sync_all();
        }
    }
    Ok(())
}

/// Flushes the filesystem holding `path` to disk.
fn sync_fs(path: &Path) -> io::Result<()> {
    let f = fs::File::open(path)?;
    // SAFETY: a valid descriptor that outlives the call.
    sys::check(unsafe { libc::syncfs(std::os::fd::AsRawFd::as_raw_fd(&f)) } as _, "syncfs")?;
    Ok(())
}

/// Deletes every layer not in `keep` (blob digests), every layer without
/// its marker, and whatever an unpack left half-done. Anything that isn't
/// one of those names is left alone.
///
/// The `.done` marker is removed before the layer directory so a layer
/// stops counting as present immediately, even if deleting its directory is
/// interrupted.
pub fn retain<'a>(root: &Path, keep: impl Iterator<Item = &'a str>) {
    let keep: std::collections::HashSet<&str> = keep.filter_map(|d| hex(d).ok()).collect();
    let Ok(entries) = fs::read_dir(root) else { return };
    let mut leftovers = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let my_pid = std::process::id().to_string();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with(".tmp-") || name.starts_with(".stale-") {
            leftovers.push(entry.path());
            continue;
        }
        if let Some(h) = name.strip_suffix(".staging") {
            let live = fs::read_to_string(entry.path())
                .ok()
                .and_then(|s| s.lines().nth(1).map(|l| l.trim().to_owned()))
                .is_some_and(|pid| pid == my_pid);
            if !live {
                leftovers.push(entry.path());
                if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    seen.insert(h.to_owned());
                }
            }
            continue;
        }
        let h = name.strip_suffix(".done").unwrap_or(name);
        if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
            seen.insert(h.to_owned());
        }
    }
    let deadline = Instant::now() + super::rmtree::INLINE_TRASH_BUDGET;
    for path in leftovers {
        super::rmtree::remove_member_until(&path, deadline);
    }
    for h in seen {
        let dir = root.join(&h);
        let mark = root.join(format!("{h}.done"));
        let live_stage = fs::read_to_string(root.join(format!("{h}.staging")))
            .ok()
            .and_then(|s| s.lines().nth(1).map(|l| l.trim().to_owned()))
            .is_some_and(|pid| pid == my_pid);
        if live_stage && dir.is_dir() {
            continue;
        }
        let whole = dir.is_dir() && mark.is_file();
        if !keep.contains(h.as_str()) || !whole {
            // Marker first: once gone, `present()` returns false even if
            // removing the directory fails or is cut short.
            super::rmtree::remove_entry(&mark);
            super::rmtree::remove_member_until(&dir, deadline);
        }
    }
}

struct Packed<'a, R> {
    inner: R,
    meter: &'a UnpackMeter,
}

impl<R: Read> Read for Packed<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.meter.packed(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Packed<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
        self.meter.packed(amt);
    }
}

struct HashedUnpack<'a, R> {
    inner: R,
    meter: &'a UnpackMeter,
    hasher: &'a mut Sha256,
}

impl<R: Read> Read for HashedUnpack<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if !self.meter.unpacked(n) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "layer expands beyond its allowed size"));
        }
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(6 + bytes.len() * 2);
    out.push_str("sha256:");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn unpack(blob: &mut impl Read, dest: &Path) -> io::Result<(u64, String)> {
    unpack_with_meter(blob, dest, None)
}

fn unpack_with_meter(blob: &mut impl Read, dest: &Path, custom: Option<UnpackMeter>) -> io::Result<(u64, String)> {
    let mut buffered = BufReader::with_capacity(256 * 1024, blob);
    let format = LayerFormat::sniff(buffered.fill_buf()?);
    let meter = custom.unwrap_or_else(|| UnpackMeter::new(format));
    let mut hasher = Sha256::new();
    let total = {
        let reader = kiri_zstd::tar_reader(format, Packed { inner: &mut buffered, meter: &meter });
        let mut hashed = HashedUnpack { inner: reader, meter: &meter, hasher: &mut hasher };
        let total = untar(&mut hashed, dest)?;
        // Drain trailing tar zero-padding to EOF so Sha256 covers the entire
        // uncompressed stream and CheckedGz/Frames verify trailers and reject
        // any trailing non-frame bytes.
        io::copy(&mut hashed, &mut io::sink())?;
        total
    };
    Ok((total, hex_lower(&hasher.finalize())))
}

/// Unpacks a layer tarball, translating OCI whiteouts into the form overlayfs
/// reads: `.wh.name` becomes a 0:0 character device `name`, and
/// `.wh..wh..opq` marks its directory opaque. Also how `copy` unpacks a
/// container's imported writable layer.
pub(super) fn untar(reader: impl Read, dest: &Path) -> io::Result<u64> {
    untar_in(reader, dest, in_user_namespace)
}

/// [`untar`], with how a user namespace is detected passed in, so tests can
/// say "in one" without making one.
pub(super) fn untar_in(reader: impl Read, dest: &Path, detect_userns: fn() -> bool) -> io::Result<u64> {
    // Only looked at once a device or fifo entry turns up.
    let mut userns = None;
    let raw_pax: super::tarnum::RawPaxSlot = std::rc::Rc::new(std::cell::RefCell::new(None));
    // Empty numbers in headers read as 0, as in Docker (#618); raw PAX `'x'`
    // payloads are captured side-by-side so binary xattr values containing
    // `0x0a` parse by length prefix instead of splitting on `\n` (#1068).
    let mut archive = tar::Archive::new(super::tarnum::GoNumbers::with_pax(reader, std::rc::Rc::clone(&raw_pax)));
    archive.set_preserve_permissions(true);
    archive.set_preserve_ownerships(true);
    archive.set_preserve_mtime(true);
    // Set below, without trusted.*: the kernel's own records (overlayfs
    // reads trusted.overlay.opaque, redirect and metacopy on these very
    // folders as layers) come from the whiteouts alone, never from what an
    // image's archive claims. Docker's store holds none either.
    archive.set_unpack_xattrs(false);
    archive.set_overwrite(true);
    let mut total = 0u64;
    // Each directory's time, set once the layer is unpacked: tar-rs gives a
    // directory none, and what is unpacked into it later would move it.
    // Cap total tar entries and whiteout mutations per layer so a tiny
    // compressed archive cannot amplify into millions of mknod/setxattr ops.
    const MAX_LAYER_ENTRIES: usize = 500_000;
    const MAX_LAYER_WHITEOUTS: usize = 100_000;
    let mut entry_count = 0usize;
    let mut whiteout_count = 0usize;
    let mut dir_times = Vec::new();
    for entry in archive.entries()? {
        entry_count += 1;
        if entry_count > MAX_LAYER_ENTRIES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("layer exceeds {MAX_LAYER_ENTRIES} tar entries")));
        }
        let mut entry = entry?;
        let entry_pax = raw_pax.borrow_mut().take();
        let path = entry.path()?.into_owned();
        let name = path.file_name().map(|n| n.as_bytes()).unwrap_or_default();
        if let Some(hidden) = name.strip_prefix(b".wh.") {
            whiteout_count += 1;
            if whiteout_count > MAX_LAYER_WHITEOUTS {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("layer exceeds {MAX_LAYER_WHITEOUTS} whiteout entries")));
            }
            // `.wh.`, `.wh..` and `.wh...` would hide the directory itself or its parent.
            if matches!(hidden, b"" | b"." | b"..") {
                return Err(escapes());
            }
            let parent = whiteout_dir(dest, path.parent().unwrap_or(Path::new("")))?;
            if hidden == b".wh..opq" {
                let p = sys::cstr(&parent)?;
                // SAFETY: valid NUL-terminated path, name and a 1-byte value.
                let ret = unsafe {
                    libc::setxattr(p.as_ptr(), c"trusted.overlay.opaque".as_ptr(), b"y".as_ptr().cast(), 1, 0)
                };
                sys::check(ret as _, "mark opaque")?;
            } else {
                let target = parent.join(std::ffi::OsStr::from_bytes(hidden));
                super::rmtree::remove_entry(&target);
                sys::mknod(&sys::cstr(&target)?, libc::S_IFCHR, 0, 0)?;
            }
            continue;
        }
        total += entry.size();
        if entry.header().entry_type().is_hard_link() {
            let source = entry.link_name()?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "hard link has no target"))?;
            let root = inroot::open_root(dest)?;
            let (from, source) = hardlink_parent(root.as_fd(), &source)?;
            let (to, name) = hardlink_parent(root.as_fd(), &path)?;
            // A link to what is already there (itself, or the same file under
            // another path) has nothing to do; clearing first would remove
            // the very file to link to.
            let same = same_entry(from.as_fd(), &source, to.as_fd(), &name)
                .map_err(|e| io::Error::new(e.kind(), format!("hard link: {}", kiri_proto::fmt_err_chain(&e))))?;
            if !same {
                // What an earlier entry left at this path goes, as in Docker.
                clear(to.as_fd(), &name)?;
                // SAFETY: parents are confined directory fds and names are NUL-terminated.
                // Flags 0 links the symlink itself, without following its absolute target.
                let ret = unsafe { libc::linkat(from.as_raw_fd(), source.as_ptr(), to.as_raw_fd(), name.as_ptr(), 0) };
                sys::check(ret as _, "hard link")?;
            }
        } else if let Some(kind) = special_kind(entry.header().entry_type()) {
            // In a user namespace (nested Docker, Sysbox, rootless, CI) the
            // kernel refuses mknod of a device, so the entry is left out, as
            // Docker leaves it out; a fifo is still made, and left out only
            // if refused.
            let userns = *userns.get_or_insert_with(detect_userns);
            if userns && kind != libc::S_IFIFO {
                // Docker removes what is at the path before leaving it out,
                // and carries on when there is no such path: a parent that
                // is missing or a file, a dangling symlink, or a loop.
                let root = inroot::open_root(dest)?;
                let cleared = hardlink_parent(root.as_fd(), &path).and_then(|(parent, name)| clear(parent.as_fd(), &name));
                match cleared {
                    Err(e) if !no_such_path(&e) => return Err(e),
                    _ => continue,
                }
            }
            make_special(dest, &path, entry.header(), kind, userns)?;
        } else {
            let xattrs = entry_xattrs(entry_pax.as_deref())?;
            if unpack_replacing(&mut entry, dest, &path)? {
                keep_zero_time(dest, &path, entry.header())?;
                set_xattrs(dest, &path, &xattrs)?;
                if entry.header().entry_type().is_dir()
                    && let Ok(mtime) = entry.header().mtime()
                {
                    // By its plain names: `./usr` and `usr` are one directory.
                    let plain = path.components().filter(|c| matches!(c, std::path::Component::Normal(_))).collect();
                    dir_times.push((plain, mtime));
                }
            }
        }
    }
    let root = inroot::open_root(dest)?;
    set_dir_times(root.as_fd(), dir_times);
    Ok(total)
}

/// Whether an extended attribute named so may be set from what an image, a
/// build or a copy says: one rule for every place the agent sets them.
/// `trusted.*` never (overlayfs reads `trusted.overlay.opaque`, `redirect`
/// and `metacopy` on these very folders, so a claimed one would change what
/// a layer shows; Docker's store holds none either). `security.*` is kept,
/// as go-archive and BuildKit keep `security.capability` (file
/// capabilities); `user.*` and the rest are kept.
pub fn xattr_from_input(name: &[u8]) -> bool {
    !name.starts_with(b"trusted.")
}

/// An entry's `SCHILY.xattr.*` records, trusted.* left out, parsed from its
/// raw length-prefixed PAX `'x'` payload (#1068).
fn entry_xattrs(raw_pax: Option<&[u8]>) -> io::Result<Vec<(CString, Vec<u8>)>> {
    match raw_pax {
        Some(bytes) => super::tarnum::pax_xattrs(bytes, xattr_from_input),
        None => Ok(Vec::new()),
    }
}

/// Sets xattrs on what an entry unpacked, found inside the layer the way
/// the tar crate placed it (a leading `/` dropped), by its folder's
/// descriptor and never through a symlink on the way; the object itself is
/// not followed either (lsetxattr), so a link gets them as itself. Never by
/// joining the entry's name to `dest`: an absolute name would then be a
/// path outside the layer. Where the file system or the kind of file takes
/// none, they are left out, as go-archive leaves them.
fn set_xattrs(dest: &Path, path: &Path, xattrs: &[(CString, Vec<u8>)]) -> io::Result<()> {
    if xattrs.is_empty() {
        return Ok(());
    }
    let root = inroot::open_root(dest)?;
    let (parent, name) = inroot::parent_strict(root.as_fd(), path)?;
    let c = inroot::at_path(parent.as_fd(), &name);
    for (k, v) in xattrs {
        // SAFETY: valid NUL-terminated path and name, a value of that length.
        if unsafe { libc::lsetxattr(c.as_ptr(), k.as_ptr(), v.as_ptr().cast(), v.len(), 0) } != 0 {
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EPERM)) {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Sets each directory's time once the layer is unpacked (#676): deepest
/// first, as Docker sets them, and the last entry's time for a directory
/// named twice. One a later entry removed, or made something else, is
/// skipped, and a time that can't be set doesn't fail the layer.
fn set_dir_times(root: BorrowedFd<'_>, mut dirs: Vec<(PathBuf, u64)>) {
    // By path, component by component, so a directory's subtree sits right
    // after it, and stable, so a path named twice keeps its entries in
    // archive order. Layers list their paths in this order already, which
    // makes the sort a single pass.
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut walk = DirWalk::default();
    let mut last: Option<&Path> = None;
    // Backwards, every directory comes before its parent, and consecutive
    // directories share most of their path, which `walk` opens only once.
    for (dir, mtime) in dirs.iter().rev() {
        if last == Some(dir.as_path()) {
            continue;
        }
        last = Some(dir);
        let _ = walk.set_time(root, dir, *mtime);
    }
}

/// The most directories a [`DirWalk`] keeps open, so a layer nested deeper
/// than this can't run the agent out of descriptors; deeper ones are opened
/// for each path on their own.
const DIR_WALK_KEEP: usize = 64;

/// Finds directories inside a layer one name at a time, as the kernel walks
/// a path but never through a symlink (one a later entry may have put
/// there) and making nothing. The parents of the last directory stay open
/// for the next one, which mostly shares them, so setting a time costs two
/// lookups of one name each.
#[derive(Default)]
struct DirWalk {
    /// The open parents of the last directory, from the layer root down.
    open: Vec<(std::ffi::OsString, OwnedFd)>,
}

impl DirWalk {
    /// Sets directory `rel`'s access and modification times to `mtime`.
    fn set_time(&mut self, root: BorrowedFd<'_>, rel: &Path, mtime: u64) -> io::Result<()> {
        let secs = i64::try_from(mtime).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "directory time out of range"))?;
        let mut names = Vec::new();
        for part in rel.components() {
            match part {
                std::path::Component::Normal(name) => names.push(name),
                std::path::Component::CurDir | std::path::Component::RootDir => {}
                _ => return Err(escapes()),
            }
        }
        // The layer root itself keeps its time, as before.
        let Some((name, parents)) = names.split_last() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the layer root"));
        };
        let shared = self.open.iter().zip(parents).take_while(|((open, _), name)| open.as_os_str() == **name).count();
        self.open.truncate(shared);
        // Past the cap, the rest of the parents are walked with one
        // descriptor at a time, kept only until the next step.
        let mut deep: Option<OwnedFd> = None;
        for part in &parents[shared..] {
            let parent = match &deep {
                Some(fd) => fd.as_fd(),
                None => self.open.last().map_or(root, |(_, fd)| fd.as_fd()),
            };
            let fd = open_dir_nofollow(parent, part)?;
            if deep.is_none() && self.open.len() < DIR_WALK_KEEP {
                self.open.push((part.to_os_string(), fd));
            } else {
                deep = Some(fd);
            }
        }
        let parent = match &deep {
            Some(fd) => fd.as_fd(),
            None => self.open.last().map_or(root, |(_, fd)| fd.as_fd()),
        };
        let name = sys::cstr(Path::new(name))?;
        // Only a directory: not a symlink, which AT_SYMLINK_NOFOLLOW would
        // give the time instead of its target, nor anything else a later
        // entry put in the directory's place. Nothing else changes the layer
        // while it unpacks.
        // SAFETY: stat is plain data (all-zero is valid); a valid directory
        // descriptor and a NUL-terminated name.
        let st = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            sys::check(libc::fstatat(parent.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) as _, "stat directory")?;
            st
        };
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        let time = libc::timespec { tv_sec: secs, tv_nsec: 0 };
        // SAFETY: a valid directory descriptor, a NUL-terminated name and two timespecs.
        let ret = unsafe { libc::utimensat(parent.as_raw_fd(), name.as_ptr(), [time, time].as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
        sys::check(ret as _, "set directory time")?;
        Ok(())
    }
}

/// Opens directory `name` in `parent` with O_NOFOLLOW; a symlink, anything
/// else that isn't a directory, and a name that isn't there are errors.
fn open_dir_nofollow(parent: BorrowedFd<'_>, name: &std::ffi::OsStr) -> io::Result<OwnedFd> {
    let name = sys::cstr(Path::new(name))?;
    // SAFETY: a valid directory descriptor and a NUL-terminated name.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    sys::check(fd as _, "open directory")?;
    // SAFETY: a fresh descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The file type of a device or fifo entry, which the tar crate would
/// unpack as an empty regular file.
fn special_kind(t: tar::EntryType) -> Option<libc::mode_t> {
    if t.is_character_special() {
        Some(libc::S_IFCHR)
    } else if t.is_block_special() {
        Some(libc::S_IFBLK)
    } else if t.is_fifo() {
        Some(libc::S_IFIFO)
    } else {
        None
    }
}

/// Makes a device node or fifo at `path` inside `dest` with the entry's
/// numbers, owner, mode and time, replacing what is there. The parent is
/// looked up inside the layer, as a hard link's is. With `may_be_refused`
/// (a user namespace), a mknod the kernel refuses leaves the entry out.
fn make_special(dest: &Path, path: &Path, h: &tar::Header, kind: libc::mode_t, may_be_refused: bool) -> io::Result<()> {
    let root = inroot::open_root(dest)?;
    let (parent, name) = hardlink_parent(root.as_fd(), path)?;
    let mode = (h.mode()? & 0o7777) as libc::mode_t;
    // A fifo has no device number, and archive writers leave its device
    // fields blank (Python's tarfile does), which is not a number: they are
    // not read for one. Docker unpacks such a fifo.
    let dev = if kind == libc::S_IFIFO {
        0
    } else {
        libc::makedev(h.device_major()?.unwrap_or(0), h.device_minor()?.unwrap_or(0))
    };
    let (uid, gid) = (h.uid()? as libc::uid_t, h.gid()? as libc::gid_t);
    let mtime = h.mtime()? as i64;
    let p = parent.as_raw_fd();
    let t = [libc::timespec { tv_sec: mtime, tv_nsec: 0 }, libc::timespec { tv_sec: mtime, tv_nsec: 0 }];
    // SAFETY: a confined parent descriptor and a single NUL-terminated name.
    unsafe {
        clear(parent.as_fd(), &name)?;
        if libc::mknodat(p, name.as_ptr(), kind | mode, dev) != 0 {
            let e = io::Error::last_os_error();
            if may_be_refused && e.raw_os_error() == Some(libc::EPERM) {
                return Ok(());
            }
            return Err(io::Error::new(e.kind(), format!("mknod: {}", kiri_proto::fmt_err_chain(&e))));
        }
        sys::check(libc::fchownat(p, name.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) as _, "chown")?;
        // mknod applies the umask.
        sys::check(libc::fchmodat(p, name.as_ptr(), mode, 0) as _, "chmod")?;
        sys::check(libc::utimensat(p, name.as_ptr(), t.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) as _, "set time")?;
    }
    Ok(())
}

/// Whether this process runs in a user namespace other than the first, read
/// as Docker reads it (moby/sys/userns): the first user namespace's
/// /proc/self/uid_map is `0 0 4294967295`. No such file means a kernel
/// without user namespaces.
fn in_user_namespace() -> bool {
    match fs::read_to_string("/proc/self/uid_map") {
        Ok(map) => uid_map_in_user_namespace(map.lines().next().unwrap_or("")),
        Err(_) => false,
    }
}

fn uid_map_in_user_namespace(first_line: &str) -> bool {
    // Empty: a namespace just made, its map not written yet.
    if first_line.is_empty() {
        return true;
    }
    let mut fields = first_line.split_whitespace().map(|f| f.parse::<u64>());
    match (fields.next(), fields.next(), fields.next()) {
        (Some(Ok(inside)), Some(Ok(outside)), Some(Ok(count))) => (inside, outside, count) != (0, 0, 4294967295),
        // Not a map: taken as the first namespace, as Docker takes it.
        _ => false,
    }
}

/// Puts back a time of 0 the tar crate made 1 (it does so for every 0, so
/// that tools which take 0 for "no time" see one). Docker keeps the 0, and
/// what a container reads must be what the archive says. Folders are left
/// alone: what is unpacked into one changes its time afterwards anyway.
pub(crate) fn keep_zero_time(dest: &Path, path: &Path, h: &tar::Header) -> io::Result<()> {
    if h.mtime()? != 0
        || h.entry_type().is_dir()
        || h.entry_type().is_hard_link()
        || h.entry_type() == tar::EntryType::XGlobalHeader
    {
        return Ok(());
    }
    let root = inroot::open_root(dest)?;
    let (parent, name) = hardlink_parent(root.as_fd(), path)?;
    let t = [libc::timespec { tv_sec: 0, tv_nsec: 0 }, libc::timespec { tv_sec: 0, tv_nsec: 0 }];
    // SAFETY: a confined parent descriptor, a NUL-terminated name and two timespecs.
    sys::check(unsafe { libc::utimensat(parent.as_raw_fd(), name.as_ptr(), t.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) } as _, "set time")?;
    Ok(())
}

/// Makes the layer `new` from the unpacked layer `base` and a delta tar:
/// every file of `base` not in `removed` is hard-linked into the new folder
/// (folders are made new), then the delta (every folder entry, every new or
/// changed entry) is unpacked over it, folder times last. A changed file
/// replaces its link, never writes through it, so `base` stays as it is;
/// an unchanged file has the same header in both, so sharing its inode is
/// exact. Only the delta's bytes cross from the host. Reads exactly what
/// `delta` gives; the layer appears whole or not at all, as `receive`'s.
#[allow(dead_code)]
pub fn receive_delta(delta: &mut impl Read, base: &str, new: &str, removed: &[&str], root: &Path) -> io::Result<Stored> {
    receive_delta_opts(delta, base, new, removed, root, true)
}

pub fn receive_delta_opts(delta: &mut impl Read, base: &str, new: &str, removed: &[&str], root: &Path, sync: bool) -> io::Result<Stored> {
    let started = Instant::now();
    let final_dir = dir(root, new)?;
    let diff_id = format!("sha256:{}", hex(new)?.to_ascii_lowercase());
    if present(root, new) && recorded_diff_id(root, new).as_deref() == Some(&diff_id) {
        if sync && !marker(root, new)?.is_file() {
            sync_and_promote(root, std::iter::once(format!("+{new}").as_str()))?;
        }
        io::copy(delta, &mut io::sink())?;
        return Ok(Stored { unpacked_bytes: 0, elapsed_ns: started.elapsed().as_nanos() as u64, diff_id });
    }
    if !present(root, base) {
        io::copy(delta, &mut io::sink())?;
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("layer {base} is not unpacked")));
    }
    let tmp = fresh_tmp(root, new)?;
    let removed: std::collections::HashSet<PathBuf> = removed.iter().map(|p| PathBuf::from(p.trim_matches('/'))).collect();
    let result = link_farm(&dir(root, base)?, &tmp, Path::new(""), &removed)
        .and_then(|()| untar(BufReader::with_capacity(256 * 1024, &mut *delta), &tmp));
    io::copy(delta, &mut io::sink())?;
    match result.and_then(|n| install_opts(root, new, &diff_id, &tmp, &final_dir, sync).map(|()| n)) {
        Ok(unpacked_bytes) => Ok(Stored { unpacked_bytes, elapsed_ns: started.elapsed().as_nanos() as u64, diff_id }),
        Err(e) => {
            let _ = super::rmtree::remove_tree(&tmp);
            if super::rmtree::is_enospc(&e) {
                super::rmtree::drain_trash_for_space(root, 0, true);
            }
            Err(e)
        }
    }
}

/// `base/rel` into `to/rel`: folders made anew with the same owner, mode
/// and xattrs, everything else hard-linked. Nothing is followed: a
/// symlink is linked as itself. The folders still to fill are a list, not
/// a recursion: a layer may be of any depth.
fn link_farm(base: &Path, to: &Path, rel: &Path, removed: &std::collections::HashSet<PathBuf>) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut todo = vec![rel.to_path_buf()];
    while let Some(rel) = todo.pop() {
        for e in fs::read_dir(base.join(&rel))? {
            let e = e?;
            let r = rel.join(e.file_name());
            if removed.contains(&r) {
                continue;
            }
            let m = fs::symlink_metadata(e.path())?;
            let dst = to.join(&r);
            if m.is_dir() {
                fs::create_dir(&dst)?;
                let c = sys::cstr(&dst)?;
                // SAFETY: valid NUL-terminated path.
                sys::check(unsafe { libc::lchown(c.as_ptr(), m.uid(), m.gid()) } as _, "chown")?;
                fs::set_permissions(&dst, fs::Permissions::from_mode(m.mode() & 0o7777))?;
                copy_xattrs(&e.path(), &dst)?;
                todo.push(r);
            } else {
                fs::hard_link(e.path(), &dst)?;
            }
        }
    }
    Ok(())
}

/// A folder's xattrs (an overlay opaque mark, `user.*`) onto its copy.
fn copy_xattrs(from: &Path, to: &Path) -> io::Result<()> {
    let (f, t) = (sys::cstr(from)?, sys::cstr(to)?);
    let mut names = vec![0u8; 4096];
    // SAFETY: valid path; at most names.len() bytes written.
    let n = unsafe { libc::llistxattr(f.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    if n <= 0 {
        return Ok(());
    }
    for name in names[..n as usize].split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let k = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let mut v = vec![0u8; 65536];
        // SAFETY: valid path and name; at most v.len() bytes written.
        let len = unsafe { libc::lgetxattr(f.as_ptr(), k.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
        if len < 0 {
            continue;
        }
        // SAFETY: valid path, name and value of that length.
        sys::check(unsafe { libc::lsetxattr(t.as_ptr(), k.as_ptr(), v.as_ptr().cast(), len as usize, 0) } as _, "copy xattr")?;
    }
    Ok(())
}

fn escapes() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "archive path escapes the layer")
}

fn hardlink_parent(root: BorrowedFd<'_>, path: &Path) -> io::Result<(OwnedFd, CString)> {
    let mut relative = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::Normal(name) => relative.push(name),
            std::path::Component::CurDir | std::path::Component::RootDir => {}
            _ => return Err(escapes()),
        }
    }
    let name = relative.file_name().ok_or_else(escapes)?;
    let parent = inroot::open(root, relative.parent().unwrap_or(Path::new("")), inroot::Last::Dir)?;
    Ok((parent.fd, sys::cstr(Path::new(name))?))
}

/// The directory under `dest` a whiteout lives in, made if missing. Every
/// step must be a real directory of this layer: an earlier entry could have
/// made one a symlink, which a check of the path's text cannot see and which
/// would carry the whiteout outside the layer.
fn whiteout_dir(dest: &Path, parent: &Path) -> io::Result<PathBuf> {
    let mut dir = dest.to_path_buf();
    for part in parent.components() {
        match part {
            std::path::Component::Normal(name) => dir.push(name),
            std::path::Component::CurDir => continue,
            _ => return Err(escapes()),
        }
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(escapes()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&dir)?,
            Err(e) => return Err(e),
        }
    }
    Ok(dir)
}

/// Unpacks `entry` as the tar crate does, which already replaces one file
/// or symlink with another, and also when an earlier entry of the layer
/// left a directory where this one isn't, or something else where this one
/// is a directory: as Docker does, the directory goes for the file, and the
/// file for the directory, while a directory over a directory is merged.
/// Only looked into once the tar crate fails, and only when it failed on
/// what is at the path (not on a path that leads outside the layer, or
/// can't be looked up), so the usual entry costs nothing more.
fn unpack_replacing<R: Read>(entry: &mut tar::Entry<'_, R>, dest: &Path, path: &Path) -> io::Result<bool> {
    let err = match entry.unpack_in(dest) {
        Ok(unpacked) => return Ok(unpacked),
        Err(e) => e,
    };
    if !matches!(err.kind(), io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory | io::ErrorKind::NotADirectory) {
        return Err(err);
    }
    let is_dir = entry.header().entry_type().is_dir();
    match replace_other_kind(dest, path, is_dir) {
        Ok(true) => entry.unpack_in(dest),
        Ok(false) => Err(err),
        Err(e) => Err(io::Error::new(e.kind(), format!("replacing {}: {}", path.display(), kiri_proto::fmt_err_chain(&e)))),
    }
}

/// Removes what is at `path` inside the layer when it is a directory and
/// the entry for it isn't, or the other way round; says whether it did.
fn replace_other_kind(dest: &Path, path: &Path, is_dir: bool) -> io::Result<bool> {
    let root = inroot::open_root(dest)?;
    let (parent, name) = hardlink_parent(root.as_fd(), path)?;
    match kind_at(parent.as_fd(), &name)? {
        Some(was_dir) if was_dir != is_dir => {
            clear(parent.as_fd(), &name)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Whether `name` in `parent` is a directory (not following a symlink), or
/// None when nothing is there.
fn kind_at(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<Option<bool>> {
    // SAFETY: stat is plain data (all-zero is valid); a valid directory
    // descriptor and a NUL-terminated name.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstatat(parent.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(libc::ENOENT) { Ok(None) } else { Err(e) };
        }
        Ok(Some(st.st_mode & libc::S_IFMT == libc::S_IFDIR))
    }
}

/// Whether `a` in `pa` and `b` in `pb` are both there and the same file
/// (device and inode, not following a symlink).
fn same_entry(pa: BorrowedFd<'_>, a: &CStr, pb: BorrowedFd<'_>, b: &CStr) -> io::Result<bool> {
    let id = |parent: BorrowedFd<'_>, name: &CStr| -> io::Result<Option<(libc::dev_t, libc::ino_t)>> {
        // SAFETY: stat is plain data (all-zero is valid); a valid directory
        // descriptor and a NUL-terminated name.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstatat(parent.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
                let e = io::Error::last_os_error();
                return if e.raw_os_error() == Some(libc::ENOENT) { Ok(None) } else { Err(e) };
            }
            Ok(Some((st.st_dev, st.st_ino)))
        }
    };
    Ok(match (id(pa, a)?, id(pb, b)?) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    })
}

/// Removes whatever is at `name` in `parent`: a directory with all in it,
/// anything else unlinked. Nothing there is fine.
fn clear(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
    match kind_at(parent, name)? {
        None => Ok(()),
        Some(true) => remove_tree(parent, name, 0),
        Some(false) => {
            // SAFETY: a valid directory descriptor and a NUL-terminated name.
            sys::check(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } as _, "remove").map(drop)
        }
    }
}

/// Whether `e` says the path can't be reached (ENOENT, ENOTDIR or ELOOP),
/// also after a lookup put its path in it.
fn no_such_path(e: &io::Error) -> bool {
    [libc::ENOENT, libc::ENOTDIR, libc::ELOOP].into_iter().any(|code| e.raw_os_error() == Some(code) || e.kind() == io::Error::from_raw_os_error(code).kind())
}

/// How deep a directory being replaced may go: each level holds one
/// descriptor while what is in it goes. A deeper one fails the layer.
const REMOVE_DEPTH: usize = 128;

/// How many times a directory is listed and emptied, as long as each listing
/// still finds names, before its removal fails.
const REMOVE_PASSES: usize = 8;

/// Removes directory `name` in `parent` and all in it, through descriptors
/// alone: every directory is opened with O_NOFOLLOW from the one above, so
/// a symlink inside is removed, never followed, and /proc isn't needed. A
/// directory on another mount than the one above it is an error, before
/// anything in it goes: another filesystem by its device, a bind mount of
/// the same one by its mount ID (statx; kernels before 5.8 lack it and see
/// only the device). Layers unpack into a fresh folder with no mounts, so
/// this is a guard, not the isolation.
///
/// Names are read in full, and the listing closed, before any goes, so
/// removing doesn't disturb the listing and only the directory's own
/// descriptor stays open while the ones below go. A directory still not
/// empty (ENOTEMPTY, or EEXIST, which POSIX also allows) is listed again
/// while the last listing found something.
fn remove_tree(parent: BorrowedFd<'_>, name: &CStr, depth: usize) -> io::Result<()> {
    if depth >= REMOVE_DEPTH {
        return Err(io::Error::other("directory too deep to replace"));
    }
    let dir = open_below(parent, name)?;
    for _ in 0..REMOVE_PASSES {
        let found = empty_dir(dir.as_fd(), depth)?;
        // SAFETY: a valid directory descriptor and a NUL-terminated name.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if found == 0 || !matches!(e.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST)) {
            return Err(io::Error::new(e.kind(), format!("remove directory: {}", kiri_proto::fmt_err_chain(&e))));
        }
    }
    Err(io::Error::other("remove directory: still not empty"))
}

/// Opens directory `name` in `parent` without following a symlink, and only
/// when it is on the same mount as `parent` (see [`remove_tree`]).
fn open_below(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: a valid directory descriptor and a NUL-terminated name.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    sys::check(fd as _, "open directory")?;
    // SAFETY: a fresh descriptor nothing else owns.
    let dir = unsafe { OwnedFd::from_raw_fd(fd) };
    if !same_mount(mount_of(dir.as_fd())?, mount_of(parent)?) {
        return Err(io::Error::other("a mount inside the directory to replace"));
    }
    Ok(dir)
}

/// The filesystem `fd` is on, and its mount's ID where the kernel tells it.
fn mount_of(fd: BorrowedFd<'_>) -> io::Result<(libc::dev_t, Option<u64>)> {
    // SAFETY: stat is plain data (all-zero is valid); fstat fills it from a
    // valid descriptor.
    let dev = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        sys::check(libc::fstat(fd.as_raw_fd(), &mut st) as _, "stat directory")?;
        st.st_dev
    };
    Ok((dev, mount_id(fd)))
}

/// The ID of the mount `fd` is on, from statx (Linux 5.8+); None when the
/// kernel can't say. The raw syscall, as musl before 1.2.5 has no wrapper.
fn mount_id(fd: BorrowedFd<'_>) -> Option<u64> {
    // SAFETY: statx is plain data (all-zero is valid); the kernel fills it
    // for a valid descriptor named by an empty path with AT_EMPTY_PATH.
    unsafe {
        let mut stx: libc::statx = std::mem::zeroed();
        let ret = libc::syscall(
            libc::SYS_statx,
            // Full-width arguments: a variadic call leaves the top half of
            // a narrower one unspecified.
            libc::c_long::from(fd.as_raw_fd()),
            c"".as_ptr(),
            libc::c_long::from(libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW),
            libc::c_long::from(libc::STATX_MNT_ID),
            &mut stx as *mut libc::statx,
        );
        (ret == 0 && stx.stx_mask & libc::STATX_MNT_ID != 0).then_some(stx.stx_mnt_id)
    }
}

/// Whether two directories are on the same mount: the same device, and the
/// same mount ID when both have one.
fn same_mount(a: (libc::dev_t, Option<u64>), b: (libc::dev_t, Option<u64>)) -> bool {
    a.0 == b.0 && !matches!((a.1, b.1), (Some(x), Some(y)) if x != y)
}

/// Removes everything in directory `dir` (see [`remove_tree`]); says how
/// many names its listing found.
fn empty_dir(dir: BorrowedFd<'_>, depth: usize) -> io::Result<usize> {
    let names = list_dir(dir)?;
    for (child, kind) in &names {
        let is_dir = match *kind {
            libc::DT_DIR => true,
            libc::DT_UNKNOWN => kind_at(dir, child)? == Some(true),
            _ => false,
        };
        if is_dir {
            remove_tree(dir, child, depth + 1)?;
        } else {
            // SAFETY: a valid directory descriptor and a NUL-terminated name.
            sys::check(unsafe { libc::unlinkat(dir.as_raw_fd(), child.as_ptr(), 0) } as _, "remove")?;
        }
    }
    Ok(names.len())
}

/// The names in directory `dir` (but . and ..) with their d_type, read
/// through a listing of its own that is closed before this returns.
fn list_dir(dir: BorrowedFd<'_>) -> io::Result<Vec<(CString, u8)>> {
    // A fresh open of "." starts at the first name, whatever an earlier
    // listing read.
    // SAFETY: a valid directory descriptor and a NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c".".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    sys::check(fd as _, "open directory")?;
    // SAFETY: a fresh descriptor nothing else owns.
    let stream = DirStream::new(unsafe { OwnedFd::from_raw_fd(fd) })?;
    let mut names = Vec::new();
    loop {
        // SAFETY: errno is this thread's; readdir reads a valid open stream
        // and sets errno only on failure.
        let ent = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(stream.0.as_ptr())
        };
        if ent.is_null() {
            let e = io::Error::last_os_error();
            return if e.raw_os_error().unwrap_or(0) == 0 { Ok(names) } else { Err(e) };
        }
        // SAFETY: readdir's entry stays valid until the next call on this
        // stream; the name is copied out first.
        let (child, kind) = unsafe { (CStr::from_ptr((*ent).d_name.as_ptr()), (*ent).d_type) };
        if !matches!(child.to_bytes(), b"." | b"..") {
            names.push((child.to_owned(), kind));
        }
    }
}

/// A directory stream, closed with its descriptor when dropped.
struct DirStream(std::ptr::NonNull<libc::DIR>);

impl DirStream {
    fn new(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: an owned directory descriptor; on success the stream owns
        // it, on failure it is still ours and `fd` closes it.
        let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        let stream = std::ptr::NonNull::new(stream).ok_or_else(io::Error::last_os_error)?;
        std::mem::forget(fd);
        Ok(DirStream(stream))
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: the stream is open and closed only here, once.
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A complete header: tar-rs refuses to unpack one with empty uid/gid.
    fn header(size: u64, mode: u32) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_size(size);
        h.set_mode(mode);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h.set_cksum();
        h
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-layers-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A layer's archive cannot put the kernel's overlay records on what it
    /// unpacks (they would hide or redirect folders of the layers below);
    /// an opaque folder comes from its whiteout; other xattrs are kept.
    /// Run as root (trusted.* needs it), or it checks nothing about them.
    #[test]
    fn a_layer_archive_never_sets_trusted_xattrs() {
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([
            ("SCHILY.xattr.trusted.overlay.redirect", &b"/etc"[..]),
            ("SCHILY.xattr.trusted.overlay.opaque", &b"y"[..]),
            ("SCHILY.xattr.user.kept", &b"1"[..]),
        ])
        .unwrap();
        let mut h = header(0, 0o755);
        h.set_entry_type(tar::EntryType::Directory);
        b.append_data(&mut h, "d/", &[][..]).unwrap();
        b.append_pax_extensions([("SCHILY.xattr.trusted.overlay.metacopy", &b""[..])]).unwrap();
        b.append_data(&mut header(1, 0o644), "f", &b"x"[..]).unwrap();
        b.append_data(&mut header(0, 0o644), "o/.wh..wh..opq", &[][..]).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("trusted");
        untar(&bytes[..], &dest).unwrap();
        let get = |p: &str, n: &std::ffi::CStr| {
            let c = sys::cstr(dest.join(p)).unwrap();
            let mut v = [0u8; 64];
            // SAFETY: valid path and name; at most v.len() bytes written.
            let n = unsafe { libc::lgetxattr(c.as_ptr(), n.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
            (n >= 0).then(|| v[..n as usize].to_vec())
        };
        assert_eq!(get("d", c"trusted.overlay.redirect"), None);
        assert_eq!(get("d", c"trusted.overlay.opaque"), None);
        assert_eq!(get("f", c"trusted.overlay.metacopy"), None);
        // SAFETY: getuid cannot fail.
        if unsafe { libc::getuid() } == 0 {
            assert_eq!(get("o", c"trusted.overlay.opaque"), Some(b"y".to_vec()), "the whiteout's opaque mark");
        }
        let user = get("d", c"user.kept");
        assert!(user.is_none() || user == Some(b"1".to_vec()));
        fs::remove_dir_all(dest).unwrap();
    }

    fn xattr_of(p: &Path, n: &std::ffi::CStr) -> Option<Vec<u8>> {
        let c = sys::cstr(p).unwrap();
        let mut v = [0u8; 64];
        // SAFETY: valid path and name; at most v.len() bytes written.
        let n = unsafe { libc::lgetxattr(c.as_ptr(), n.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
        (n >= 0).then(|| v[..n as usize].to_vec())
    }

    /// An entry whose name is written as given (the tar crate's builder
    /// refuses absolute names and `..`), after a PAX record of `pax`.
    fn raw_entry(b: &mut tar::Builder<Vec<u8>>, name: &[u8], kind: tar::EntryType, link: Option<&str>, pax: &[(&str, &[u8])]) {
        if !pax.is_empty() {
            b.append_pax_extensions(pax.iter().copied()).unwrap();
        }
        let mut h = header(0, if kind.is_dir() { 0o755 } else { 0o644 });
        h.set_entry_type(kind);
        h.as_old_mut().name[..name.len()].copy_from_slice(name);
        if let Some(l) = link {
            h.set_link_name(l).unwrap();
        }
        h.set_cksum();
        b.append(&h, &[][..]).unwrap();
    }

    /// An entry's extended attributes land on what it unpacked inside the
    /// layer, never on a path outside it: an absolute name (in the header
    /// or in a PAX `path` record) is unpacked inside the layer, and its
    /// attributes go there too; `..`, a symlinked folder made earlier in
    /// the same layer and a folder replaced by a symlink by a later entry
    /// lead nowhere outside. Before, `dest.join("/abs")` was `/abs`, and
    /// the agent set the attribute on its own root's file (the host's on a
    /// Linux host).
    #[test]
    fn extended_attributes_stay_inside_the_layer() {
        let base = scratch("xattr-confined");
        let (dest, outside) = (base.join("layer"), base.join("outside"));
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim");
        fs::write(&victim, "keep").unwrap();
        // Whether user.* can be set here at all (tmpfs takes it from 6.6).
        let probe = sys::cstr(&base.join("outside")).unwrap();
        // SAFETY: valid path, name and value.
        let user_ok = unsafe { libc::lsetxattr(probe.as_ptr(), c"user.probe".as_ptr(), b"1".as_ptr().cast(), 1, 0) } == 0;
        let abs = victim.as_os_str().as_bytes();
        let rel_up = String::from("../outside/victim");
        let mark: &[(&str, &[u8])] = &[("SCHILY.xattr.user.kiri", b"set")];
        let mut b = tar::Builder::new(Vec::new());
        // 1: an absolute name in the header.
        raw_entry(&mut b, abs, tar::EntryType::Regular, None, mark);
        // 2: an absolute name in a PAX path record.
        b.append_pax_extensions([("path", abs), ("SCHILY.xattr.user.kiri", &b"pax"[..])]).unwrap();
        let mut h = header(0, 0o644);
        h.set_path("short").unwrap();
        h.set_cksum();
        b.append(&h, &[][..]).unwrap();
        // 3: `..`.
        raw_entry(&mut b, rel_up.as_bytes(), tar::EntryType::Regular, None, mark);
        // 4: through a folder that an earlier entry made a symlink to outside.
        raw_entry(&mut b, b"lnk", tar::EntryType::Symlink, Some(outside.to_str().unwrap()), &[]);
        raw_entry(&mut b, b"lnk/victim", tar::EntryType::Regular, None, mark);
        // 5: a folder, then the same name replaced by a symlink, then a file under it.
        raw_entry(&mut b, b"swap/", tar::EntryType::Directory, None, &[]);
        raw_entry(&mut b, b"swap", tar::EntryType::Symlink, Some(outside.to_str().unwrap()), &[]);
        raw_entry(&mut b, b"swap/victim", tar::EntryType::Regular, None, mark);
        // 6: a symlink entry with an attribute: set on the link, never on what it points at.
        raw_entry(&mut b, b"tolink", tar::EntryType::Symlink, Some(victim.to_str().unwrap()), mark);
        let bytes = b.into_inner().unwrap();
        // Some of these the unpack refuses (the tar crate's own checks): an
        // error is fine; what matters is what is left outside.
        let r = untar(&bytes[..], &dest);
        assert_eq!(xattr_of(&victim, c"user.kiri"), None, "an attribute was set outside the layer (unpack: {r:?})");
        assert_eq!(xattr_of(&outside, c"user.kiri"), None);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        // Run each kind alone too, so a refusal of one cannot hide another.
        for (i, entries) in [&[0usize][..], &[1], &[2], &[3, 4], &[5, 6, 7], &[8]].iter().enumerate() {
            let mut b = tar::Builder::new(Vec::new());
            for e in *entries {
                match e {
                    0 => raw_entry(&mut b, abs, tar::EntryType::Regular, None, mark),
                    1 => {
                        b.append_pax_extensions([("path", abs), ("SCHILY.xattr.user.kiri", &b"pax"[..])]).unwrap();
                        let mut h = header(0, 0o644);
                        h.set_path("short").unwrap();
                        h.set_cksum();
                        b.append(&h, &[][..]).unwrap();
                    }
                    2 => raw_entry(&mut b, rel_up.as_bytes(), tar::EntryType::Regular, None, mark),
                    3 => raw_entry(&mut b, b"lnk", tar::EntryType::Symlink, Some(outside.to_str().unwrap()), &[]),
                    4 => raw_entry(&mut b, b"lnk/victim", tar::EntryType::Regular, None, mark),
                    5 => raw_entry(&mut b, b"swap/", tar::EntryType::Directory, None, &[]),
                    6 => raw_entry(&mut b, b"swap", tar::EntryType::Symlink, Some(outside.to_str().unwrap()), &[]),
                    7 => raw_entry(&mut b, b"swap/victim", tar::EntryType::Regular, None, mark),
                    _ => raw_entry(&mut b, b"tolink", tar::EntryType::Symlink, Some(victim.to_str().unwrap()), mark),
                }
            }
            let d = base.join(format!("alone-{i}"));
            fs::create_dir_all(&d).unwrap();
            let r = untar(&b.into_inner().unwrap()[..], &d);
            assert_eq!(xattr_of(&victim, c"user.kiri"), None, "case {i}: set outside the layer (unpack: {r:?})");
            // The absolute names land inside, with their attribute.
            if user_ok && i < 2 {
                r.unwrap();
                let inside = d.join(victim.strip_prefix("/").unwrap());
                assert_eq!(xattr_of(&inside, c"user.kiri"), Some(if i == 0 { b"set".to_vec() } else { b"pax".to_vec() }), "case {i}: on the unpacked file");
            }
        }
        fs::remove_dir_all(&base).unwrap();
    }

    /// Ordinary images keep the attributes they had: file capabilities on a
    /// binary, user.* on a file and on a folder, on the same objects as
    /// when the tar crate set them itself.
    #[test]
    fn ordinary_extended_attributes_are_kept() {
        // SAFETY: getuid cannot fail.
        if unsafe { libc::getuid() } != 0 {
            eprintln!("skipped: security.capability needs root");
            return;
        }
        // VFS_CAP_REVISION_2 with cap_net_bind_service permitted and effective.
        let cap: [u8; 20] = [0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([("SCHILY.xattr.user.dir", &b"d"[..])]).unwrap();
        let mut h = header(0, 0o755);
        h.set_entry_type(tar::EntryType::Directory);
        b.append_data(&mut h, "usr/bin/", &[][..]).unwrap();
        b.append_pax_extensions([("SCHILY.xattr.security.capability", &cap[..])]).unwrap();
        b.append_data(&mut header(2, 0o755), "usr/bin/ping", &b"\x7fE"[..]).unwrap();
        b.append_pax_extensions([("SCHILY.xattr.user.file", &b"f"[..])]).unwrap();
        b.append_data(&mut header(1, 0o644), "etc/conf", &b"x"[..]).unwrap();
        let dest = scratch("xattr-ordinary");
        untar(&b.into_inner().unwrap()[..], &dest).unwrap();
        assert_eq!(xattr_of(&dest.join("usr/bin/ping"), c"security.capability"), Some(cap.to_vec()));
        let probe = xattr_of(&dest.join("etc/conf"), c"user.file");
        if probe.is_some() {
            assert_eq!(probe, Some(b"f".to_vec()));
            assert_eq!(xattr_of(&dest.join("usr/bin"), c"user.dir"), Some(b"d".to_vec()));
        } else {
            eprintln!("user.* not taken by this file system: only the capability checked");
        }
        fs::remove_dir_all(&dest).unwrap();
    }

    /// A layer's temporary folder has a name no one can guess ahead (the
    /// process and a random part) and is made new: never one that is
    /// already there, a link to elsewhere included.
    #[test]
    fn a_temporary_layer_folder_is_unpredictable_and_new() {
        let root = scratch("tmpname");
        let digest = format!("sha256:{}", "cd".repeat(32));
        let (a, b) = (fresh_tmp(&root, &digest).unwrap(), fresh_tmp(&root, &digest).unwrap());
        assert_ne!(a, b);
        for t in [&a, &b] {
            let name = t.file_name().unwrap().to_str().unwrap();
            assert!(name.starts_with(&format!(".tmp-{}-{}-", "cd".repeat(32), std::process::id())), "{name}");
            assert!(fs::symlink_metadata(t).unwrap().is_dir());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_path_named_again_as_another_kind_takes_the_later_entry() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        // As Docker's archive.Unpack: what is at the path goes, unless both
        // are directories, which merge.
        let mut b = tar::Builder::new(Vec::new());
        let mut add = |path: &str, kind: tar::EntryType, link: Option<&str>, data: &[u8]| {
            let mut h = header(data.len() as u64, if kind.is_symlink() { 0o777 } else { 0o755 });
            h.set_entry_type(kind);
            h.set_mtime(1_000_000);
            match link {
                Some(to) => b.append_link(&mut h, path, to).unwrap(),
                None => {
                    h.set_cksum();
                    b.append_data(&mut h, path, data).unwrap();
                }
            }
        };
        use tar::EntryType::{Directory as D, Fifo, Link, Regular as F, Symlink as S};
        // A directory with a file in it, then a file.
        add("swap1", D, None, b"");
        add("swap1/inner", F, None, b"old");
        add("swap1", F, None, b"new");
        // A symlink (to a directory outside), then a directory.
        add("swap2", S, Some("/srv"), b"");
        add("swap2", D, None, b"");
        add("swap2/in", F, None, b"in");
        // A file, then a directory.
        add("swap3", F, None, b"x");
        add("swap3", D, None, b"");
        // A directory, then a symlink: the symlink, as in Docker (which also
        // sets the gone directory's time on the link's target; here the
        // target is left alone).
        add("swap4", D, None, b"");
        add("swap4/inner", F, None, b"");
        add("swap4", S, Some("swap1"), b"");
        // A directory, then a hard link; a file, then a hard link.
        add("swap5", D, None, b"");
        add("swap5/inner", F, None, b"");
        add("swap5", Link, Some("swap1"), b"");
        add("swap6", F, None, b"other");
        add("swap6", Link, Some("swap1"), b"");
        // A directory, then a fifo.
        add("swap7", D, None, b"");
        add("swap7/inner", F, None, b"");
        add("swap7", Fifo, None, b"");
        // A directory twice: merged, the first one's file kept.
        add("keep", D, None, b"");
        add("keep/a", F, None, b"a");
        add("keep", D, None, b"");
        let bytes = b.into_inner().unwrap();

        let dest = scratch("retype");
        untar_in(&bytes[..], &dest, || false).unwrap();
        let meta = |p: &str| fs::symlink_metadata(dest.join(p)).unwrap();
        assert_eq!(fs::read(dest.join("swap1")).unwrap(), b"new");
        assert!(meta("swap2").is_dir() && meta("swap2/in").is_file());
        assert!(meta("swap3").is_dir());
        assert_eq!(fs::read_link(dest.join("swap4")).unwrap(), Path::new("swap1"));
        assert_eq!(meta("swap5").ino(), meta("swap1").ino());
        assert_eq!(meta("swap6").ino(), meta("swap1").ino());
        assert!(meta("swap7").file_type().is_fifo());
        assert_eq!(fs::read(dest.join("keep/a")).unwrap(), b"a");
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn a_hard_link_to_itself_keeps_the_file() {
        let mut b = tar::Builder::new(Vec::new());
        b.append_data(&mut header(4, 0o644), "a", &b"data"[..]).unwrap();
        let mut h = header(0, 0o777);
        h.set_entry_type(tar::EntryType::Symlink);
        b.append_link(&mut h, "here", ".").unwrap();
        for (path, to) in [("a", "a"), ("here/a", "a"), ("b", "a"), ("b", "a")] {
            let mut h = header(0, 0o644);
            h.set_entry_type(tar::EntryType::Link);
            b.append_link(&mut h, path, to).unwrap();
        }
        let bytes = b.into_inner().unwrap();
        let dest = scratch("self-link");
        untar_in(&bytes[..], &dest, || false).unwrap();
        assert_eq!(fs::read(dest.join("a")).unwrap(), b"data");
        assert_eq!(fs::read(dest.join("b")).unwrap(), b"data");
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn a_retype_stays_inside_the_layer() {
        let mut b = tar::Builder::new(Vec::new());
        let mut add = |path: &str, kind: tar::EntryType, link: Option<&str>| {
            let mut h = header(0, if kind.is_symlink() { 0o777 } else { 0o755 });
            h.set_entry_type(kind);
            match link {
                Some(to) => b.append_link(&mut h, path, to).unwrap(),
                None => {
                    h.set_cksum();
                    b.append_data(&mut h, path, io::empty()).unwrap();
                }
            }
        };
        use tar::EntryType::{Directory as D, Regular as F, Symlink as S};
        // A file under a parent that is an absolute symlink: the tar crate
        // refuses it (the link leads off the layer), and what the link would
        // name inside the layer stays.
        add("real", D, None);
        add("real/x", D, None);
        add("real/x/keep", F, None);
        add("lnk", S, Some("/real"));
        add("lnk/x", F, None);
        let bytes = b.into_inner().unwrap();
        let dest = scratch("retype-abs-parent");
        assert!(untar_in(&bytes[..], &dest, || false).is_err());
        assert!(dest.join("real/x/keep").is_file());
        fs::remove_dir_all(dest).unwrap();

        // Under a relative symlink inside the layer, as in Docker: the
        // directory it reaches goes for the file.
        let mut b = tar::Builder::new(Vec::new());
        let mut add = |path: &str, kind: tar::EntryType, link: Option<&str>| {
            let mut h = header(0, if kind.is_symlink() { 0o777 } else { 0o755 });
            h.set_entry_type(kind);
            match link {
                Some(to) => b.append_link(&mut h, path, to).unwrap(),
                None => {
                    h.set_cksum();
                    b.append_data(&mut h, path, io::empty()).unwrap();
                }
            }
        };
        add("real", D, None);
        add("real/x", D, None);
        add("real/x/keep", F, None);
        add("lnk", S, Some("real"));
        add("lnk/x", F, None);
        let bytes = b.into_inner().unwrap();
        let dest = scratch("retype-rel-parent");
        untar_in(&bytes[..], &dest, || false).unwrap();
        assert!(fs::symlink_metadata(dest.join("real/x")).unwrap().is_file());
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn a_replaced_directory_goes_without_following_links() {
        // Outside the layer: a directory its symlinks point to.
        let outside = scratch("retype-outside");
        fs::write(outside.join("keep"), b"keep").unwrap();
        let dest = scratch("retype-tree");
        let mut deep = dest.join("d");
        fs::create_dir(&deep).unwrap();
        std::os::unix::fs::symlink(&outside, deep.join("abs")).unwrap();
        for i in 0..40 {
            deep.push(format!("{i}"));
            fs::create_dir(&deep).unwrap();
            fs::write(deep.join("f"), b"f").unwrap();
            std::os::unix::fs::symlink(&outside, deep.join("out")).unwrap();
        }
        let root = inroot::open_root(&dest).unwrap();
        clear(root.as_fd(), c"d").unwrap();
        assert!(!dest.join("d").exists());
        assert_eq!(fs::read(outside.join("keep")).unwrap(), b"keep");

        // Wide: more names than one listing buffer holds, files and folders.
        let wide = dest.join("w");
        fs::create_dir(&wide).unwrap();
        for i in 0..3000 {
            if i % 10 == 0 {
                fs::create_dir(wide.join(format!("d{i}"))).unwrap();
                fs::write(wide.join(format!("d{i}/f")), b"").unwrap();
            } else {
                fs::write(wide.join(format!("f{i}-{}", "x".repeat(40))), b"").unwrap();
            }
        }
        clear(root.as_fd(), c"w").unwrap();
        assert!(!wide.exists());

        // Deeper than a removal goes: an error, not a run out of descriptors.
        let mut deep = dest.join("e");
        for _ in 0..REMOVE_DEPTH + 2 {
            fs::create_dir(&deep).unwrap();
            deep.push("n");
        }
        assert!(clear(root.as_fd(), c"e").is_err());
        drop(root);
        fs::remove_dir_all(dest).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn a_device_left_out_in_a_user_namespace_still_replaces() {
        // Docker removes the directory, then leaves the device out.
        let mut b = tar::Builder::new(Vec::new());
        let mut h = header(0, 0o755);
        h.set_entry_type(tar::EntryType::Directory);
        h.set_cksum();
        b.append_data(&mut h, "dev", io::empty()).unwrap();
        b.append_data(&mut header(1, 0o644), "dev/x", &b"x"[..]).unwrap();
        let mut h = header(0, 0o666);
        h.set_entry_type(tar::EntryType::Char);
        h.set_device_major(1).unwrap();
        h.set_device_minor(3).unwrap();
        h.set_cksum();
        b.append_data(&mut h, "dev", io::empty()).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("retype-userns");
        untar_in(&bytes[..], &dest, || true).unwrap();
        assert!(fs::symlink_metadata(dest.join("dev")).is_err());
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn a_device_left_out_where_there_is_no_such_path_is_skipped() {
        // Under a file, a loop, a missing parent or a dangling symlink:
        // Docker finds no such path and carries on.
        let mut b = tar::Builder::new(Vec::new());
        b.append_data(&mut header(1, 0o644), "pf", &b"x"[..]).unwrap();
        let mut h = header(0, 0o777);
        h.set_entry_type(tar::EntryType::Symlink);
        b.append_link(&mut h, "lp", "lp").unwrap();
        let mut h = header(0, 0o777);
        h.set_entry_type(tar::EntryType::Symlink);
        b.append_link(&mut h, "dl", "missing").unwrap();
        for path in ["pf/dev", "lp/dev", "nodir/dev", "dl/dev"] {
            let mut h = header(0, 0o666);
            h.set_entry_type(tar::EntryType::Char);
            h.set_device_major(1).unwrap();
            h.set_device_minor(3).unwrap();
            h.set_cksum();
            b.append_data(&mut h, path, io::empty()).unwrap();
        }
        b.append_data(&mut header(1, 0o644), "after", &b"a"[..]).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("retype-userns-skip");
        untar_in(&bytes[..], &dest, || true).unwrap();
        assert_eq!(fs::read(dest.join("pf")).unwrap(), b"x");
        assert!(dest.join("after").is_file());
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn a_replaced_directory_does_not_reach_into_a_mount() {
        let dest = scratch("retype-mount");
        fs::create_dir_all(dest.join("d/m")).unwrap();
        fs::write(dest.join("d/f"), b"f").unwrap();
        let m = sys::cstr(dest.join("d/m")).unwrap();
        // SAFETY: NUL-terminated strings.
        if unsafe { libc::mount(c"tmpfs".as_ptr(), m.as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null()) } != 0 {
            eprintln!("skipped: no tmpfs mount here ({})", io::Error::last_os_error());
            fs::remove_dir_all(dest).unwrap();
            return;
        }
        fs::write(dest.join("d/m/keep"), b"keep").unwrap();
        let root = inroot::open_root(&dest).unwrap();
        let err = clear(root.as_fd(), c"d").unwrap_err();
        assert!(err.to_string().contains("mount"), "{err}");
        assert_eq!(fs::read(dest.join("d/m/keep")).unwrap(), b"keep");
        // SAFETY: a NUL-terminated path.
        unsafe { libc::umount(m.as_ptr()) };

        // A bind mount of the same filesystem: the same device, another
        // mount ID (a kernel before 5.8 can't tell it apart: skipped).
        if mount_id(root.as_fd()).is_none() {
            eprintln!("skipped: no mount IDs on this kernel");
        } else {
            let src = scratch("retype-bind-src");
            fs::write(src.join("keep"), b"keep").unwrap();
            let s = sys::cstr(&src).unwrap();
            // SAFETY: NUL-terminated strings.
            assert_eq!(unsafe { libc::mount(s.as_ptr(), m.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) }, 0, "{}", io::Error::last_os_error());
            let err = clear(root.as_fd(), c"d").unwrap_err();
            assert!(err.to_string().contains("mount"), "{err}");
            assert_eq!(fs::read(src.join("keep")).unwrap(), b"keep");
            // SAFETY: a NUL-terminated path.
            unsafe { libc::umount(m.as_ptr()) };
            fs::remove_dir_all(src).unwrap();
        }
        drop(root);
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn directories_keep_the_layers_time() {
        use std::os::unix::fs::MetadataExt;

        // #676: a directory, an empty one, and one whose files come after it.
        let dir = |path: &str, mtime: u64| {
            let mut h = header(0, 0o755);
            h.set_entry_type(tar::EntryType::Directory);
            h.set_mtime(mtime);
            h.set_cksum();
            (h, path.to_owned())
        };
        let mut b = tar::Builder::new(Vec::new());
        for (mut h, p) in [dir("usr", 1_000_000), dir("usr/bin", 2_000_000), dir("mnt", 3_000_000)] {
            b.append_data(&mut h, p, io::empty()).unwrap();
        }
        let mut h = header(2, 0o755);
        h.set_mtime(4_000_000);
        h.set_cksum();
        b.append_data(&mut h, "usr/bin/tool", &b"#!"[..]).unwrap();
        let bytes = b.into_inner().unwrap();

        let dest = scratch("dir-times");
        untar(&bytes[..], &dest).unwrap();
        let mtime = |p: &str| fs::symlink_metadata(dest.join(p)).unwrap().mtime();
        assert_eq!(mtime("usr"), 1_000_000);
        assert_eq!(mtime("usr/bin"), 2_000_000, "after its file was unpacked into it");
        assert_eq!(mtime("mnt"), 3_000_000, "an empty one");
        assert_eq!(mtime("usr/bin/tool"), 4_000_000);

        // A directory a later entry turned into a symlink (after a whiteout
        // removed it): its time is not set through the link, nor through a
        // link on the way.
        std::os::unix::fs::symlink("/mnt", dest.join("swapped")).unwrap();
        let root = inroot::open_root(&dest).unwrap();
        // A walk that has the directories of the last path open, and one
        // that starts fresh.
        let mut walk = DirWalk::default();
        walk.set_time(root.as_fd(), Path::new("usr/bin"), 2_000_000).unwrap();
        for walk in [&mut walk, &mut DirWalk::default()] {
            assert!(walk.set_time(root.as_fd(), Path::new("swapped"), 9).is_err());
            assert!(walk.set_time(root.as_fd(), Path::new("swapped/x"), 9).is_err());
            assert!(walk.set_time(root.as_fd(), Path::new("usr/bin/tool"), 9).is_err(), "a file");
            assert!(walk.set_time(root.as_fd(), Path::new("gone"), 9).is_err(), "nothing is made");
            assert!(walk.set_time(root.as_fd(), Path::new("usr/gone/x"), 9).is_err(), "nothing is made");
            assert!(walk.set_time(root.as_fd(), Path::new("usr/../mnt"), 9).is_err());
        }
        assert!(!dest.join("gone").exists() && !dest.join("usr/gone").exists());
        assert_eq!(mtime("mnt"), 3_000_000, "the link's target keeps its own time");
        assert_eq!(mtime("usr/bin/tool"), 4_000_000);
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn directory_times_in_any_order_depth_and_kind() {
        use std::os::unix::fs::MetadataExt;

        let mut b = tar::Builder::new(Vec::new());
        // `./dot`, then `dot/` further on (the tar crate's builder drops a
        // leading `./`, so it is written by hand).
        let mut h = header(0, 0o755);
        h.as_gnu_mut().unwrap().name[..5].copy_from_slice(b"./dot");
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mtime(7_000_000);
        h.set_cksum();
        b.append(&h, io::empty()).unwrap();
        let mut add = |path: &str, kind: tar::EntryType, mtime: u64, link: Option<&str>| {
            let mut h = header(0, if kind.is_symlink() { 0o777 } else { 0o755 });
            h.set_entry_type(kind);
            h.set_mtime(mtime);
            match link {
                Some(to) => b.append_link(&mut h, path, to).unwrap(),
                None => {
                    h.set_cksum();
                    b.append_data(&mut h, path, io::empty()).unwrap();
                }
            }
        };
        let dir = tar::EntryType::Directory;
        // Out of order, with names that sort between a directory and its
        // children byte by byte ("a-c", "a.d" before "a/b").
        add("a/b", dir, 2_000_000, None);
        add("a-c", dir, 3_000_000, None);
        add("a", dir, 1_000_000, None);
        add("a.d", dir, 4_000_000, None);
        add("a/b/c", dir, 5_000_000, None);
        // Named twice: the later entry's time, also when spelt another way
        // (`./dot` came first).
        add("dup", dir, 6_000_000, None);
        add("dup", dir, 7_000_000, None);
        add("dot/", dir, 6_000_000, None);
        // Deeper than a walk keeps open, then a sibling at each end.
        let mut deep = String::from("deep");
        let mut deeps = vec![deep.clone()];
        for i in 0..(DIR_WALK_KEEP + 20) {
            deep.push_str(&format!("/{i}"));
            deeps.push(deep.clone());
        }
        for (i, p) in deeps.iter().enumerate() {
            add(p, dir, 10_000_000 + i as u64, None);
        }
        add(&format!("{deep}-sib"), dir, 8_000_000, None);
        add("deep/0-sib", dir, 9_000_000, None);
        // A symlink to a directory keeps its own time, and so does the directory.
        add("real", dir, 11_000_000, None);
        add("sw", tar::EntryType::Symlink, 14_000_000, Some("real"));
        let bytes = b.into_inner().unwrap();

        let dest = scratch("dir-times-order");
        untar(&bytes[..], &dest).unwrap();
        let mtime = |p: &str| fs::symlink_metadata(dest.join(p)).unwrap().mtime();
        for (p, t) in [("a", 1_000_000), ("a/b", 2_000_000), ("a-c", 3_000_000), ("a.d", 4_000_000), ("a/b/c", 5_000_000), ("dup", 7_000_000), ("dot", 6_000_000)] {
            assert_eq!(mtime(p), t, "{p}");
        }
        for (i, p) in deeps.iter().enumerate() {
            assert_eq!(mtime(p), 10_000_000 + i as i64, "{p}");
        }
        assert_eq!(mtime(&format!("{deep}-sib")), 8_000_000);
        assert_eq!(mtime("deep/0-sib"), 9_000_000);
        assert_eq!(mtime("real"), 11_000_000);
        assert_eq!(mtime("sw"), 14_000_000, "the symlink's own time");
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn hardlinks_preserve_source_inode() {
        use std::os::unix::fs::MetadataExt;

        for (i, link) in [None, Some("target"), Some("/target"), Some("/missing-target")].into_iter().enumerate() {
            let mut b = tar::Builder::new(Vec::new());
            b.append_data(&mut header(2, 0o644), "target", &b"[]"[..]).unwrap();
            let source = if let Some(to) = link {
                let mut h = header(0, 0o777);
                h.set_entry_type(tar::EntryType::Symlink);
                b.append_link(&mut h, "source", to).unwrap();
                "source"
            } else {
                "target"
            };
            let mut h = header(0, 0o777);
            h.set_entry_type(tar::EntryType::Link);
            b.append_link(&mut h, "nested/manifest.nix", source).unwrap();
            let bytes = b.into_inner().unwrap();
            let dest = scratch(&format!("hardlink-{i}"));
            untar(&bytes[..], &dest).unwrap();
            let from = fs::symlink_metadata(dest.join(source)).unwrap();
            let to = fs::symlink_metadata(dest.join("nested/manifest.nix")).unwrap();
            assert_eq!((from.dev(), from.ino()), (to.dev(), to.ino()), "{link:?}");
            if let Some(link) = link {
                assert_eq!(fs::read_link(dest.join("nested/manifest.nix")).unwrap(), Path::new(link));
            } else {
                assert_eq!(fs::read(dest.join("nested/manifest.nix")).unwrap(), b"[]");
            }
            fs::remove_dir_all(dest).unwrap();
        }
    }

    #[test]
    fn hardlinks_resolve_parents_inside_layer() {
        use std::os::unix::fs::MetadataExt;

        let mut b = tar::Builder::new(Vec::new());
        b.append_data(&mut header(1, 0o644), "dir/file", &b"x"[..]).unwrap();
        let mut h = header(0, 0o777);
        h.set_entry_type(tar::EntryType::Symlink);
        b.append_link(&mut h, "alias", "dir").unwrap();
        let mut h = header(0, 0o777);
        h.set_entry_type(tar::EntryType::Link);
        b.append_link(&mut h, "alias/copy", "alias/file").unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("hardlink-parents");
        untar(&bytes[..], &dest).unwrap();
        assert_eq!(fs::read(dest.join("dir/copy")).unwrap(), b"x");
        assert_eq!(fs::metadata(dest.join("dir/file")).unwrap().ino(), fs::metadata(dest.join("dir/copy")).unwrap().ino());
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn hardlink_paths_cannot_escape_layer() {
        use std::os::unix::fs::MetadataExt;

        for (i, (source, target)) in [
            ("../outside/secret", "copied"),
            ("escape/secret", "copied"),
            ("file", "escape/copied"),
            ("file", "../outside/copied"),
        ].into_iter().enumerate() {
            let base = scratch(&format!("hardlink-escape-{i}"));
            let dest = base.join("layer");
            let outside = base.join("outside");
            fs::create_dir(&dest).unwrap();
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("secret"), b"keep").unwrap();
            let mut b = tar::Builder::new(Vec::new());
            b.append_data(&mut header(1, 0o644), "file", &b"x"[..]).unwrap();
            let mut h = header(0, 0o777);
            h.set_entry_type(tar::EntryType::Symlink);
            b.append_link(&mut h, "escape", &outside).unwrap();
            let mut h = header(0, 0o777);
            h.set_entry_type(tar::EntryType::Link);
            h.set_link_name(source).unwrap();
            // The builder refuses a traversal path; an untrusted archive need not.
            h.as_mut_bytes()[..target.len()].copy_from_slice(target.as_bytes());
            h.set_cksum();
            b.append(&h, io::empty()).unwrap();
            let bytes = b.into_inner().unwrap();
            let _ = untar(&bytes[..], &dest);
            assert_eq!(fs::read_link(dest.join("escape")).unwrap(), outside);
            assert!(!dest.join("copied").exists());
            assert!(!outside.join("copied").exists());
            assert_eq!(fs::read(outside.join("secret")).unwrap(), b"keep");
            assert_eq!(fs::symlink_metadata(outside.join("secret")).unwrap().nlink(), 1);
            fs::remove_dir_all(base).unwrap();
        }
    }

    #[test]
    fn trusted_xattrs_from_a_layer_are_dropped() {
        assert!(!xattr_from_input(b"trusted.overlay.redirect"));
        assert!(!xattr_from_input(b"trusted.overlay.metacopy"));
        assert!(!xattr_from_input(b"trusted.overlay.opaque"));
        assert!(!xattr_from_input(b"trusted.anything"));
        assert!(xattr_from_input(b"security.capability"));
        assert!(xattr_from_input(b"user.kiri"));
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([("SCHILY.xattr.trusted.overlay.redirect", &b"/etc"[..])]).unwrap();
        let mut h = header(0, 0o755);
        h.set_entry_type(tar::EntryType::Directory);
        b.append_data(&mut h, "./d", &b""[..]).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("trusted");
        untar(&bytes[..], &dest).unwrap();
        let p = sys::cstr(&dest.join("d")).unwrap();
        // SAFETY: valid path and name; a zero-length probe.
        let n = unsafe { libc::lgetxattr(p.as_ptr(), c"trusted.overlay.redirect".as_ptr(), std::ptr::null_mut(), 0) };
        assert!(n < 0, "a layer set trusted.overlay.redirect");
        let _ = fs::remove_dir_all(&dest);
    }

    /// A macOS tar's `com.apple.*` xattr (no such namespace on Linux) is
    /// skipped, not a failed layer.
    #[test]
    fn foreign_xattrs_are_skipped() {
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([("SCHILY.xattr.com.apple.provenance", &b"\x01\x02"[..]), ("SCHILY.xattr.user.kiri", &b"1"[..])]).unwrap();
        let mut h = header(1, 0o644);
        b.append_data(&mut h, "./icid", &b"x"[..]).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("xattrs");
        untar(&bytes[..], &dest).expect("a foreign xattr must not fail the layer");
        assert_eq!(fs::read_to_string(dest.join("icid")).unwrap(), "x");
        let _ = fs::remove_dir_all(&dest);
    }

    /// A layer whose first entry makes `foo` a symlink to `/` and whose
    /// second writes `foo/x` must not write outside the layer directory.
    #[test]
    fn symlink_parent_cannot_escape_layer() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = header(0, 0o777);
        h.set_entry_type(tar::EntryType::Symlink);
        b.append_link(&mut h, "foo", "/").unwrap();
        let mut h = header(1, 0o644);
        b.append_data(&mut h, "foo/x", &b"x"[..]).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("escape");
        let err = untar(&bytes[..], &dest).expect_err("writing through a symlinked parent must fail");
        // The refusal must be the path check, not some other unpack error.
        assert!(err.to_string().contains("outside"), "unexpected error: {err}");
        assert!(!Path::new("/x").is_file() || fs::read_to_string("/x").map_or(true, |c| c != "x"), "escaped to /x");
        let _ = fs::remove_dir_all(&dest);
    }

    fn whiteout_layer(entries: &[(&str, Option<&str>)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, link) in entries {
            if let Some(to) = link {
                let mut h = header(0, 0o777);
                h.set_entry_type(tar::EntryType::Symlink);
                b.append_link(&mut h, name, to).unwrap();
            } else {
                let mut h = header(0, 0o644);
                b.append_data(&mut h, name, &[][..]).unwrap();
            }
        }
        b.into_inner().unwrap()
    }

    /// A whiteout under a symlink to a directory outside the layer must not
    /// delete, replace or mark anything there.
    #[test]
    fn whiteout_through_symlink_stays_in_layer() {
        let outside = scratch("wh-outside");
        fs::write(outside.join("victim"), "keep").unwrap();
        let to = outside.to_str().unwrap();
        for hidden in ["foo/.wh.victim", "foo/.wh..wh..opq"] {
            let dest = scratch("wh-escape");
            let bytes = whiteout_layer(&[("foo", Some(to)), (hidden, None)]);
            let err = untar(&bytes[..], &dest).expect_err(hidden);
            assert!(err.to_string().contains("escapes"), "{hidden}: unexpected error: {err}");
            assert_eq!(fs::read_to_string(outside.join("victim")).unwrap(), "keep", "{hidden}");
            assert!(!outside.join(&hidden[4..]).exists(), "{hidden}: placeholder written outside");
            let _ = fs::remove_dir_all(&dest);
        }
        let _ = fs::remove_dir_all(&outside);
    }

    /// Whiteouts naming the directory itself or its parent are refused
    /// before anything is removed.
    #[test]
    fn whiteout_of_dot_or_dotdot_is_refused() {
        for hidden in ["d/.wh.", "d/.wh..", "d/.wh..."] {
            let dest = scratch("wh-dots");
            fs::create_dir_all(dest.join("d")).unwrap();
            fs::write(dest.join("d/keep"), "x").unwrap();
            let bytes = whiteout_layer(&[(hidden, None)]);
            let err = untar(&bytes[..], &dest).expect_err(hidden);
            assert!(err.to_string().contains("escapes"), "{hidden}: unexpected error: {err}");
            assert!(dest.join("d/keep").is_file(), "{hidden}");
            let _ = fs::remove_dir_all(&dest);
        }
    }

    /// A whiteout whose own path is absolute (the tar builder won't write
    /// one, so the header is patched by hand) must not reach outside.
    #[test]
    fn whiteout_path_cannot_escape_layer() {
        let base = scratch("wh-abs");
        let dest = base.join("layer");
        fs::create_dir(&dest).unwrap();
        fs::write(base.join("keep"), "x").unwrap();
        let path = format!("{}/.wh.keep", base.display());
        let mut b = tar::Builder::new(Vec::new());
        b.append_data(&mut header(0, 0o644), "a".repeat(path.len()), &[][..]).unwrap();
        let mut bytes = b.into_inner().unwrap();
        bytes[..100].fill(0);
        bytes[..path.len()].copy_from_slice(path.as_bytes());
        bytes[148..156].fill(b' ');
        let checksum: u32 = bytes[..512].iter().map(|b| u32::from(*b)).sum();
        bytes[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        assert!(untar(&bytes[..], &dest).is_err());
        assert!(base.join("keep").is_file());
        let _ = fs::remove_dir_all(&base);
    }

    /// A hard link to `/bin/tool` links the layer's `bin/tool`, as with Docker
    /// (issue 302). `..` is refused; `root` → `/` is followed inside the layer,
    /// where `etc/hostname` doesn't exist; nothing is linked in either case.
    #[test]
    fn absolute_hard_link_is_read_from_the_layer_root() {
        let layer = |to: &str| {
            let mut b = tar::Builder::new(Vec::new());
            b.append_data(&mut header(3, 0o755), "bin/tool", &b"hi\n"[..]).unwrap();
            let mut h = header(0, 0o777);
            h.set_entry_type(tar::EntryType::Symlink);
            b.append_link(&mut h, "root", "/").unwrap();
            let mut h = header(0, 0o755);
            h.set_entry_type(tar::EntryType::Link);
            b.append_link(&mut h, "bin/tool-1.0", to).unwrap();
            b.into_inner().unwrap()
        };
        let dest = scratch("abs-link");
        untar(&layer("/bin/tool")[..], &dest).unwrap();
        let (tool, link) = (fs::metadata(dest.join("bin/tool")).unwrap(), fs::metadata(dest.join("bin/tool-1.0")).unwrap());
        assert_eq!(std::os::unix::fs::MetadataExt::ino(&link), std::os::unix::fs::MetadataExt::ino(&tool), "not a hard link");
        let _ = fs::remove_dir_all(&dest);

        for (to, why) in [("/../../etc/hostname", "escapes"), ("/root/etc/hostname", "No such file"), ("/bin/nope", "No such file")] {
            let dest = scratch("abs-link-bad");
            let err = untar(&layer(to)[..], &dest).expect_err(to);
            assert!(err.to_string().contains(why), "{to}: unexpected error: {err}");
            assert!(!dest.join("bin/tool-1.0").exists(), "{to}: linked");
            let _ = fs::remove_dir_all(&dest);
        }
    }

    /// An ordinary whiteout becomes overlayfs's 0:0 character device and
    /// leaves no `.wh.` file behind. mknod needs root, as in the guest.
    #[test]
    fn whiteout_becomes_char_device() {
        // SAFETY: a plain getter.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root for mknod");
            return;
        }
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let dest = scratch("wh-ok");
        fs::create_dir_all(dest.join("etc")).unwrap();
        fs::write(dest.join("etc/gone"), "x").unwrap();
        let bytes = whiteout_layer(&[("etc/.wh.gone", None)]);
        untar(&bytes[..], &dest).unwrap();
        let m = fs::symlink_metadata(dest.join("etc/gone")).unwrap();
        assert!(m.file_type().is_char_device() && m.rdev() == 0, "not a 0:0 char device");
        assert!(!dest.join("etc/.wh.gone").exists(), "placeholder left behind");
        let _ = fs::remove_dir_all(&dest);
        // As `docker commit` writes them: no owner or time, which tar-rs
        // would refuse to unpack. A whiteout is never unpacked, so it works,
        // and missing parents are made.
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(0);
        h.set_mode(0o644);
        b.append_data(&mut h, "usr/share/.wh.doc", std::io::empty()).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("wh-bare");
        untar(&bytes[..], &dest).unwrap();
        assert!(fs::symlink_metadata(dest.join("usr/share/doc")).unwrap().file_type().is_char_device());
        let _ = fs::remove_dir_all(&dest);
    }

    fn layer_blob(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in files {
            b.append_data(&mut header(data.len() as u64, 0o644), name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn send(root: &Path, digest: &str, blob: &[u8]) -> Stored {
        let begin = LayerBegin { digest, size: blob.len() as u64 };
        receive(&mut &blob[..], &begin, root).unwrap()
    }

    /// A stored layer is present only with its marker; one cut short
    /// (directory, no marker) is not, and is replaced when sent again.
    #[test]
    fn layer_without_marker_is_replaced() {
        let root = scratch("marker");
        let blob = layer_blob(&[("bin/sh", b"real")]);
        send(&root, D1, &blob);
        assert!(present(&root, D1));
        assert_eq!(fs::read(dir(&root, D1).unwrap().join("bin/sh")).unwrap(), b"real");

        // What a VM stopped before the flush leaves: names, empty contents.
        fs::remove_file(marker(&root, D1).unwrap()).unwrap();
        fs::write(dir(&root, D1).unwrap().join("bin/sh"), b"").unwrap();
        assert!(!present(&root, D1));
        send(&root, D1, &blob);
        assert!(present(&root, D1));
        assert_eq!(fs::read(dir(&root, D1).unwrap().join("bin/sh")).unwrap(), b"real");
        let _ = fs::remove_dir_all(&root);
    }

    /// Retain keeps whole layers it is told to and deletes the rest:
    /// unlisted layers, unmarked ones, leftovers. Other names stay.
    #[test]
    fn retain_deletes_unused_and_broken_layers() {
        let root = scratch("retain");
        let blob = layer_blob(&[("f", b"x")]);
        send(&root, D1, &blob);
        send(&root, D2, &blob);
        let broken = "3".repeat(64);
        fs::create_dir(root.join(&broken)).unwrap();
        fs::create_dir(root.join(format!(".stale-{broken}-1"))).unwrap();
        fs::create_dir(root.join(format!(".tmp-{broken}"))).unwrap();
        fs::write(root.join("other"), "keep").unwrap();

        retain(&root, [D1, &format!("sha256:{broken}")].into_iter());
        assert!(present(&root, D1));
        assert!(!dir(&root, D2).unwrap().exists() && !marker(&root, D2).unwrap().exists());
        assert!(!root.join(&broken).exists(), "unmarked layer kept");
        assert!(!root.join(format!(".stale-{broken}-1")).exists() && !root.join(format!(".tmp-{broken}")).exists());
        assert!(root.join("other").is_file());
        let _ = fs::remove_dir_all(&root);
    }

    /// Layers with read-only subdirectories (Go module caches, Nix stores)
    /// are still removed along with their `.done` markers, and orphan `.done`
    /// markers without a layer directory go too (#722).
    #[test]
    fn retain_removes_readonly_layer_dirs_and_orphan_markers() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("retain-ro");
        let blob = layer_blob(&[("sub/file", b"hello")]);
        send(&root, D1, &blob);
        send(&root, D2, &blob);
        // Make D2's subdirectory read-only (0555) so plain remove_dir_all
        // fails when running without CAP_DAC_OVERRIDE.
        let sub = dir(&root, D2).unwrap().join("sub");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();
        // An orphan `.done` marker with no directory beside it.
        let orphan = "4".repeat(64);
        fs::write(root.join(format!("{orphan}.done")), b"").unwrap();

        retain(&root, [D1].into_iter());
        assert!(present(&root, D1), "referenced layer stays");
        assert!(!dir(&root, D2).unwrap().exists(), "unreferenced read-only layer dir must go");
        assert!(!marker(&root, D2).unwrap().exists(), "unreferenced layer .done marker must go");
        assert!(!root.join(format!("{orphan}.done")).exists(), "orphan .done marker must go");
        let _ = fs::remove_dir_all(&root);
    }

    fn tar_of(entries: &[(&str, char, &[u8], u64)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, kind, data, mtime) in entries {
            let mut h = header(0, 0o644);
            h.set_mtime(*mtime);
            match kind {
                'd' => {
                    h.set_entry_type(tar::EntryType::Directory);
                    h.set_mode(0o755);
                    h.set_cksum();
                    b.append_data(&mut h, name, &[][..]).unwrap();
                }
                'l' | 'h' => {
                    h.set_entry_type(if *kind == 'l' { tar::EntryType::Symlink } else { tar::EntryType::Link });
                    b.append_link(&mut h, name, std::str::from_utf8(data).unwrap()).unwrap();
                }
                _ => {
                    h.set_size(data.len() as u64);
                    h.set_cksum();
                    b.append_data(&mut h, name, *data).unwrap();
                }
            }
        }
        b.into_inner().unwrap()
    }

    /// Everything about each path under `d` a container could see.
    fn tree(d: &Path) -> Vec<String> {
        use std::os::unix::fs::MetadataExt;
        let mut out = Vec::new();
        let mut stack = vec![PathBuf::new()];
        let mut inodes: Vec<u64> = Vec::new();
        while let Some(rel) = stack.pop() {
            let mut names: Vec<_> = fs::read_dir(d.join(&rel)).unwrap().map(|e| e.unwrap().file_name()).collect();
            names.sort();
            for n in names {
                let r = rel.join(&n);
                let m = fs::symlink_metadata(d.join(&r)).unwrap();
                // Which other path shares the inode, as an index in walk order.
                let shared = if m.is_dir() { None } else { inodes.iter().position(|i| *i == m.ino()) };
                if !m.is_dir() {
                    inodes.push(m.ino());
                }
                let body = if m.is_file() { String::from_utf8_lossy(&fs::read(d.join(&r)).unwrap()).into_owned() } else if m.file_type().is_symlink() { fs::read_link(d.join(&r)).unwrap().display().to_string() } else { String::new() };
                out.push(format!("{} {:o} {}:{} {} {} {:?} {body}", r.display(), m.mode(), m.uid(), m.gid(), m.size(), m.mtime(), shared));
                if m.is_dir() {
                    stack.push(r);
                }
            }
        }
        out.sort();
        out
    }

    /// A layer made from the one below it and a delta is the layer the
    /// full tar unpacks to: same tree, same times, same links; the base
    /// keeps its own bytes.
    #[test]
    fn a_layer_from_a_delta_equals_the_full_unpack() {
        // SAFETY: a plain getter.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root to keep owners");
            return;
        }
        const D3: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
        let root = scratch("delta");
        let base = tar_of(&[
            ("app/", 'd', b"", 100),
            ("app/a", 'f', b"A", 101),
            ("app/b", 'f', b"B", 102),
            ("app/d/", 'd', b"", 103),
            ("app/d/c", 'f', b"C", 104),
            ("app/h", 'h', b"app/a", 101),
            ("app/l", 'l', b"a", 105),
        ]);
        let full = tar_of(&[
            ("app/", 'd', b"", 200),
            ("app/a", 'f', b"A", 101),
            ("app/b", 'f', b"B2", 202),
            ("app/d/", 'd', b"", 203),
            ("app/e", 'f', b"E", 204),
            ("app/h", 'h', b"app/a", 101),
            ("app/l", 'l', b"a", 105),
        ]);
        let delta = tar_of(&[("app/", 'd', b"", 200), ("app/b", 'f', b"B2", 202), ("app/d/", 'd', b"", 203), ("app/e", 'f', b"E", 204)]);
        send(&root, D1, &base);
        let before = tree(&dir(&root, D1).unwrap());
        receive_delta(&mut &delta[..], D1, D2, &["app/d/c"], &root).unwrap();
        send(&root, D3, &full);
        assert!(present(&root, D2));
        assert_eq!(tree(&dir(&root, D2).unwrap()), tree(&dir(&root, D3).unwrap()));
        assert_eq!(tree(&dir(&root, D1).unwrap()), before, "the base changed");
        let _ = fs::remove_dir_all(&root);
    }

    /// A layer made from a base 1000 folders deep, on a thread with an
    /// ordinary stack (2 MiB): the base's tree is linked in whole.
    #[test]
    fn a_layer_from_a_delta_over_a_base_1000_folders_deep() {
        // SAFETY: a plain getter.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root to keep owners");
            return;
        }
        let root = scratch("deepdelta");
        let names: Vec<String> = (1..=1000).map(|n| "d/".repeat(n)).collect();
        let file = format!("{}f", "d/".repeat(1000));
        let mut entries: Vec<(&str, char, &[u8], u64)> = names.iter().map(|n| (n.as_str(), 'd', &b""[..], 100)).collect();
        entries.push((file.as_str(), 'f', b"deep", 100));
        let base = tar_of(&entries);
        let delta = tar_of(&[("top", 'f', b"top", 200)]);
        send(&root, D1, &base);
        let r = root.clone();
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || receive_delta(&mut &delta[..], D1, D2, &[], &r).unwrap())
            .unwrap()
            .join()
            .unwrap();
        let new = dir(&root, D2).unwrap();
        assert_eq!(fs::read(new.join(&file)).unwrap(), b"deep");
        assert_eq!(fs::read(new.join("top")).unwrap(), b"top");
        let _ = fs::remove_dir_all(&root);
    }

    /// A layer unpacked as it arrives: the blob's digest is checked, the
    /// tar's (diff_id) given back, the folder kept only when asked.
    #[test]
    fn a_streamed_layer_checks_both_digests() {
        // SAFETY: a plain getter.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root to keep owners");
            return;
        }
        let root = scratch("streamed");
        let tar = layer_blob(&[("etc/x", b"hello")]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        io::Write::write_all(&mut gz, &tar).unwrap();
        let blob = gz.finish().unwrap();
        let digest = digest_of({
            let mut h = sha2::Sha256::new();
            h.update(&blob);
            h
        });
        let want_diff = digest_of({
            let mut h = sha2::Sha256::new();
            h.update(&tar);
            h
        });
        let (diff_id, folder, _) = unpack_streamed(&mut &blob[..], &digest, "application/vnd.oci.image.layer.v1.tar+gzip", &root).unwrap();
        assert_eq!(diff_id, want_diff);
        assert!(!present(&root, &digest), "not a layer until kept");
        assert_eq!(diff_id_of(&mut &blob[..], &digest, "application/vnd.oci.image.layer.v1.tar+gzip").unwrap(), want_diff, "read whole without unpacking");
        keep(&root, &digest, &folder, &diff_id).unwrap();
        assert!(present(&root, &digest));
        assert_eq!(fs::read(dir(&root, &digest).unwrap().join("etc/x")).unwrap(), b"hello");
        // The marker records the identity the host checked: a later pull of
        // the same blob is answered with it, not with a bare "present".
        assert_eq!(recorded_diff_id(&root, &digest).as_deref(), Some(want_diff.as_str()));
        fs::write(marker(&root, &digest).unwrap(), "").unwrap();
        assert_eq!(recorded_diff_id(&root, &digest), None, "an older, empty marker records none");
        record_diff_id(&root, &digest, &want_diff).unwrap();
        assert_eq!(recorded_diff_id(&root, &digest).as_deref(), Some(want_diff.as_str()));
        // A blob that is not what its digest says leaves nothing.
        let err = unpack_streamed(&mut &blob[..], D2, "application/vnd.oci.image.layer.v1.tar+gzip", &root).unwrap_err();
        assert!(err.to_string().contains("arrived as"), "{err}");
        assert!(fs::read_dir(&root).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".tmp-")));
        let _ = fs::remove_dir_all(&root);
    }

    /// Device nodes and fifos come out as such, numbers, owner and mode kept,
    /// not as the empty files the tar crate would make of them.
    #[test]
    fn devices_and_fifos_are_unpacked_as_themselves() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        // SAFETY: a plain getter.
        if unsafe { libc::geteuid() } != 0 || in_user_namespace() {
            eprintln!("skipped: needs root outside a user namespace for mknod");
            return;
        }
        let mut b = tar::Builder::new(Vec::new());
        for (name, kind, major, minor, mode) in [("dev/null", tar::EntryType::Char, 1, 3, 0o666), ("dev/loop9", tar::EntryType::Block, 7, 9, 0o660), ("pipe", tar::EntryType::Fifo, 0, 0, 0o640)] {
            let mut h = header(0, mode);
            h.set_entry_type(kind);
            h.set_device_major(major).unwrap();
            h.set_device_minor(minor).unwrap();
            h.set_uid(12);
            h.set_mtime(1_600_000_000);
            h.set_cksum();
            b.append_data(&mut h, name, &[][..]).unwrap();
        }
        // A fifo whose device fields are blank, as other archive writers
        // leave them.
        let mut h = header(0, 0o600);
        h.set_entry_type(tar::EntryType::Fifo);
        h.as_gnu_mut().unwrap().dev_major = [b' '; 8];
        h.as_gnu_mut().unwrap().dev_minor = [b' '; 8];
        h.set_cksum();
        b.append_data(&mut h, "blankpipe", &[][..]).unwrap();
        let bytes = b.into_inner().unwrap();
        let dest = scratch("special");
        untar(&bytes[..], &dest).unwrap();
        let m = |p: &str| fs::symlink_metadata(dest.join(p)).unwrap();
        let null = m("dev/null");
        assert!(null.file_type().is_char_device());
        assert_eq!((libc::major(null.rdev()), libc::minor(null.rdev()), null.mode() & 0o7777, null.uid(), null.mtime()), (1, 3, 0o666, 12, 1_600_000_000));
        let lp = m("dev/loop9");
        assert!(lp.file_type().is_block_device());
        assert_eq!((libc::major(lp.rdev()), libc::minor(lp.rdev()), lp.mode() & 0o7777), (7, 9, 0o660));
        let pipe = m("pipe");
        assert!(pipe.file_type().is_fifo());
        assert_eq!(pipe.mode() & 0o7777, 0o640);
        assert!(m("blankpipe").file_type().is_fifo());
        let _ = fs::remove_dir_all(&dest);
    }

    /// A layer with a character device, a block device, a fifo and a file
    /// after them, all owned by root.
    fn layer_with_devices() -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = header(0, 0o755);
        h.set_entry_type(tar::EntryType::Directory);
        h.set_cksum();
        b.append_data(&mut h, "dev/", &[][..]).unwrap();
        for (name, kind, major, minor) in [("dev/null", tar::EntryType::Char, 1, 3), ("dev/loop9", tar::EntryType::Block, 7, 9), ("pipe", tar::EntryType::Fifo, 0, 0)] {
            let mut h = header(0, 0o640);
            h.set_entry_type(kind);
            h.set_device_major(major).unwrap();
            h.set_device_minor(minor).unwrap();
            h.set_cksum();
            b.append_data(&mut h, name, &[][..]).unwrap();
        }
        b.append_data(&mut header(2, 0o644), "after", &b"ok"[..]).unwrap();
        b.into_inner().unwrap()
    }

    /// What a user namespace gets of [`layer_with_devices`], as Docker
    /// unpacks it there: no file for either device, the fifo, and the rest
    /// of the layer.
    fn assert_unpacked_as_in_a_user_namespace(dest: &Path) {
        use std::os::unix::fs::FileTypeExt;
        for dev in ["dev/null", "dev/loop9"] {
            assert!(fs::symlink_metadata(dest.join(dev)).is_err(), "{dev}: a device is left out in a user namespace");
        }
        assert!(fs::symlink_metadata(dest.join("pipe")).unwrap().file_type().is_fifo(), "a fifo is still made");
        assert_eq!(fs::read(dest.join("after")).unwrap(), b"ok", "the rest of the layer unpacks");
    }

    /// Docker's test of /proc/self/uid_map: only the first namespace's own
    /// map is outside a user namespace.
    #[test]
    fn a_user_namespace_is_told_from_uid_map_as_docker_tells_it() {
        for (line, userns) in [
            ("         0          0 4294967295", false),
            ("0 0 4294967295", false),
            ("0 165536 65536", true),
            ("0 1000 1", true),
            ("0 0 1", true),
            ("0 0 65536", true),
            ("", true),
            ("not a map", false),
        ] {
            assert_eq!(uid_map_in_user_namespace(line), userns, "{line:?}");
        }
    }

    /// The detection seam: told it is in a user namespace, the unpack leaves
    /// out the devices (mknod would fail there and, before, failed the whole
    /// layer) and keeps the rest. Needs no privilege: a fifo is made by
    /// anyone.
    #[test]
    fn devices_are_left_out_when_told_of_a_user_namespace() {
        let bytes = layer_with_devices();
        let dest = scratch("userns-seam");
        untar_in(&bytes[..], &dest, || true).expect("a layer with devices unpacks in a user namespace");
        assert_unpacked_as_in_a_user_namespace(&dest);
        let _ = fs::remove_dir_all(&dest);
    }

    /// The same in a real user namespace: the test binary runs this test
    /// again in a new one, root inside mapped to the caller outside, where
    /// the kernel refuses mknod of a device with EPERM. Skipped where no
    /// user namespace can be made (a container's seccomp profile, a
    /// sysctl).
    #[test]
    fn a_layer_with_devices_unpacks_in_a_real_user_namespace() {
        use std::os::unix::process::CommandExt;
        const INSIDE: &str = "KIRI_TEST_IN_USER_NAMESPACE";
        if std::env::var_os(INSIDE).is_some() {
            assert!(in_user_namespace(), "uid_map: {:?}", fs::read_to_string("/proc/self/uid_map"));
            let bytes = layer_with_devices();
            let dest = scratch("userns-real");
            untar(&bytes[..], &dest).expect("a layer with devices unpacks in a user namespace");
            assert_unpacked_as_in_a_user_namespace(&dest);
            let _ = fs::remove_dir_all(&dest);
            return;
        }
        // Built before the fork: the child only makes system calls.
        // SAFETY: plain getters.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let uid_map = format!("0 {uid} 1");
        let gid_map = format!("0 {gid} 1");
        let module = module_path!();
        let name = format!("{}::a_layer_with_devices_unpacks_in_a_real_user_namespace", &module[module.find("::").unwrap() + 2..]);
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([name.as_str(), "--exact", "--nocapture", "--test-threads=1"]).env(INSIDE, "1");
        // SAFETY: between fork and exec only unshare, open, write and close.
        unsafe {
            cmd.pre_exec(move || {
                let write = |path: &std::ffi::CStr, data: &[u8]| -> io::Result<()> {
                    let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let n = libc::write(fd, data.as_ptr().cast(), data.len());
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    if n != data.len() as isize {
                        return Err(e);
                    }
                    Ok(())
                };
                if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    return Err(io::Error::last_os_error());
                }
                write(c"/proc/self/setgroups", b"deny")?;
                write(c"/proc/self/uid_map", uid_map.as_bytes())?;
                write(c"/proc/self/gid_map", gid_map.as_bytes())
            });
        }
        let status = match cmd.status() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("skipped: no user namespace can be made here: {e}");
                return;
            }
        };
        assert!(status.success(), "unpacking in a user namespace failed: {status}");
    }

    /// A time of 0 in the archive is 0 on disk, as Docker unpacks it. The
    /// tar crate makes it 1 ("0-mtime files ... some tools don't ingest them
    /// well"), which a container then sees, and a build that copies the
    /// file keeps.
    #[test]
    fn a_zero_time_stays_zero() {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: a plain getter.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root to keep owners");
            return;
        }
        let bytes = tar_of(&[("d", 'd', b"", 0), ("d/f", 'f', b"x", 0), ("d/l", 'l', b"f", 0), ("g", 'f', b"y", 5)]);
        let dest = scratch("zero-time");
        untar(&bytes[..], &dest).unwrap();
        let t = |p: &str| fs::symlink_metadata(dest.join(p)).unwrap().mtime();
        assert_eq!((t("d"), t("d/f"), t("d/l"), t("g")), (0, 0, 0, 5));
        let _ = fs::remove_dir_all(&dest);
    }

    /// A layer that expands past its cap is refused.
    #[test]
    fn expansion_is_capped() {
        let mut b = tar::Builder::new(Vec::new());
        let data = vec![0u8; 4096];
        let mut h = header(data.len() as u64, 0o644);
        b.append_data(&mut h, "big", &data[..]).unwrap();
        let bytes = b.into_inner().unwrap();
        // As in receive(): a layer that fails is discarded, never reused.
        let capped = scratch("cap");
        let meter = UnpackMeter::with_cap(|_| 1024);
        let mut hasher = Sha256::new();
        assert!(untar(HashedUnpack { inner: &bytes[..], meter: &meter, hasher: &mut hasher }, &capped).is_err());
        let _ = fs::remove_dir_all(&capped);
        let fresh = scratch("cap-ok");
        assert_eq!(untar(&bytes[..], &fresh).unwrap(), 4096);
        let _ = fs::remove_dir_all(&fresh);
        assert_eq!(kiri_proto::layer_unpack_cap(LayerFormat::Gzip, 1), 1 << 30);
        assert_eq!(kiri_proto::layer_unpack_cap(LayerFormat::Gzip, 1 << 40), 64 << 30);
        assert_eq!(kiri_proto::layer_unpack_cap(LayerFormat::Zstd, 1), 1 << 30);
        assert_eq!(kiri_proto::layer_unpack_cap(LayerFormat::Zstd, 1 << 40), 64 << 30);
    }

    #[test]
    fn pax_global_header_with_zero_mtime_unpacks() {
        // #993: git archive writes a PAX XGlobalHeader with mtime == 0 that
        // unpack_in ignores without creating a file; keep_zero_time must not
        // try to utimensat `pax_global_header`.
        let mut b = tar::Builder::new(Vec::new());
        let pax = b"52 comment=0123456789abcdef0123456789abcdef01234567\n";
        let mut gh = header(pax.len() as u64, 0o644);
        gh.set_entry_type(tar::EntryType::XGlobalHeader);
        gh.set_mtime(0);
        gh.set_cksum();
        b.append_data(&mut gh, "pax_global_header", &pax[..]).unwrap();
        let mut fh = header(3, 0o644);
        fh.set_mtime(123);
        fh.set_cksum();
        b.append_data(&mut fh, "file.txt", &b"ok\n"[..]).unwrap();
        let bytes = b.into_inner().unwrap();

        let dest = scratch("pax-global-zero");
        untar(&bytes[..], &dest).unwrap();
        assert!(!dest.join("pax_global_header").exists());
        assert_eq!(fs::read(dest.join("file.txt")).unwrap(), b"ok\n");
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn receive_records_diff_id_unpacks_multiframe_zstd_and_rejects_trailing_gzip() {
        let root = scratch("diffid-codecs");
        let raw_tar = layer_blob(&[("hello.txt", b"hello world\n")]);
        let expected_diff_id = hex_lower(&Sha256::digest(&raw_tar));

        // Split raw_tar across two zstd frames separated by a skippable frame.
        let mid = raw_tar.len() / 2;
        let f1 = ruzstd::encoding::compress_to_vec(&raw_tar[..mid], ruzstd::encoding::CompressionLevel::Fastest);
        let skip = [&0x184D_2A53u32.to_le_bytes()[..], &4u32.to_le_bytes(), b"meta"].concat();
        let f2 = ruzstd::encoding::compress_to_vec(&raw_tar[mid..], ruzstd::encoding::CompressionLevel::Fastest);
        let zst_blob = [f1, skip, f2].concat();

        let stored = send(&root, D1, &zst_blob);
        assert_eq!(stored.diff_id, expected_diff_id);
        assert_eq!(recorded_diff_id(&root, D1).as_deref(), Some(expected_diff_id.as_str()));
        assert_eq!(fs::read(dir(&root, D1).unwrap().join("hello.txt")).unwrap(), b"hello world\n");

        // Pre-upgrade empty `.done` marker: recorded_diff_id returns None, and
        // re-sending replaces the layer and writes the verified diff_id.
        fs::write(marker(&root, D1).unwrap(), b"").unwrap();
        assert_eq!(recorded_diff_id(&root, D1), None);
        let stored_again = send(&root, D1, &zst_blob);
        assert_eq!(stored_again.diff_id, expected_diff_id);
        assert_eq!(recorded_diff_id(&root, D1).as_deref(), Some(expected_diff_id.as_str()));

        // Gzip with trailing non-gzip polyglot bytes must fail and leave stream aligned.
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&raw_tar).unwrap();
        let mut polyglot = enc.finish().unwrap();
        polyglot.extend_from_slice(&layer_blob(&[("pwn", b"extra")]));
        let mut wire = polyglot.clone();
        wire.extend_from_slice(b"NEXTFRAME");
        let begin = LayerBegin { digest: D2, size: polyglot.len() as u64 };
        let mut reader = &wire[..];
        assert!(receive(&mut reader, &begin, &root).is_err());
        assert!(!present(&root, D2));
        assert_eq!(reader, b"NEXTFRAME");

        let _ = fs::remove_dir_all(&root);
    }

    const ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

    fn zstd(b: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(b, ruzstd::encoding::CompressionLevel::Fastest)
    }

    fn skippable(payload: &[u8]) -> Vec<u8> {
        [&0x184D_2A5Fu32.to_le_bytes()[..], &(payload.len() as u32).to_le_bytes(), payload].concat()
    }

    /// 30 files of 1000 bytes (1536 bytes of tar each), and the tar cut into
    /// three at file boundaries, as zstd:chunked cuts it: the last part
    /// holds the tar's end.
    type Files = Vec<(String, Vec<u8>)>;

    fn thirty_files() -> (Files, Vec<u8>, [Vec<u8>; 3]) {
        let files: Vec<(String, Vec<u8>)> = (0..30).map(|i| (format!("zt/f{i:03}"), vec![b'a' + i as u8; 1000])).collect();
        let tar = layer_blob(&files.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect::<Vec<_>>());
        let parts = [tar[..10 * 1536].to_vec(), tar[10 * 1536..20 * 1536].to_vec(), tar[20 * 1536..].to_vec()];
        (files, tar, parts)
    }

    fn send_zstd(root: &Path, blob: &[u8]) -> io::Result<Stored> {
        receive(&mut &blob[..], &LayerBegin { digest: D1, size: blob.len() as u64 }, root)
    }

    /// A zstd layer may be several frames back to back, with skippable and
    /// empty frames among them: every file of every frame is unpacked.
    #[test]
    fn every_frame_of_a_zstd_layer_is_unpacked() {
        let (files, tar, [a, b, c]) = thirty_files();
        let layouts = [
            ("one frame", zstd(&tar)),
            ("three frames", [zstd(&a), zstd(&b), zstd(&c)].concat()),
            ("skippable frames between and after", [zstd(&a), skippable(b"x"), zstd(&b), skippable(&[0; 300]), zstd(&c), skippable(b"toc")].concat()),
            ("empty frames", [zstd(b""), zstd(&a), zstd(b""), zstd(&b), zstd(&c), zstd(b"")].concat()),
        ];
        for (what, blob) in layouts {
            let root = scratch("zstd-frames");
            send_zstd(&root, &blob).unwrap_or_else(|e| panic!("{what}: {e}"));
            for (name, data) in &files {
                let got = fs::read(dir(&root, D1).unwrap().join(name)).unwrap_or_else(|e| panic!("{what}: {name}: {e}"));
                assert!(&got == data, "{what}: {name}");
            }
            let _ = fs::remove_dir_all(&root);
        }
    }

    /// Bytes after the last frame that are not a frame, a last frame cut
    /// short, a wrong checksum: the layer is refused and not stored, as
    /// Docker refuses it, never unpacked short.
    #[test]
    fn a_damaged_zstd_layer_is_refused() {
        let (_, _, [a, b, c]) = thirty_files();
        let whole = [zstd(&a), zstd(&b), zstd(&c)].concat();
        let cut = zstd(&c).len() / 2;
        for (what, blob) in [("garbage after the frames", [&whole[..], b"garbage"].concat()), ("last frame cut short", whole[..whole.len() - cut].to_vec())] {
            let root = scratch("zstd-damaged");
            assert!(send_zstd(&root, &blob).is_err(), "{what}");
            assert!(!present(&root, D1), "{what}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    /// The expansion cap counts every frame, the ones after the tar's end too.
    #[test]
    fn the_expansion_cap_counts_every_frame() {
        static CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fn fixed_cap(_: u64) -> u64 {
            CAP.load(std::sync::atomic::Ordering::Relaxed)
        }
        let (_, tar, _) = thirty_files();
        let blob = [zstd(&tar), zstd(&vec![0u8; 2 << 20])].concat();
        let dest = scratch("zstd-cap");
        let mut r = &blob[..];
        assert!(unpack(&mut r, &dest).is_ok(), "within the cap");
        let _ = fs::remove_dir_all(&dest);
        let dest = scratch("zstd-cap2");
        let mut r = &blob[..];
        CAP.store(tar.len() as u64 + (1 << 20), std::sync::atomic::Ordering::Relaxed);
        assert!(unpack_with_meter(&mut r, &dest, Some(UnpackMeter::with_cap(fixed_cap))).is_err(), "frames after the tar's end count toward the cap");
        let _ = fs::remove_dir_all(&dest);
    }

    /// The streamed unpack (a pull that unpacks as the blob arrives) reads
    /// every frame too, and its diff_id is the whole tar's.
    #[test]
    fn a_streamed_zstd_layer_is_unpacked_from_every_frame() {
        let (files, tar, [a, b, c]) = thirty_files();
        let blob = [zstd(&a), skippable(b"x"), zstd(&b), zstd(&c), skippable(b"toc")].concat();
        let digest = digest_of({
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &blob);
            h
        });
        let root = scratch("zstd-streamed");
        let (diff_id, folder, _) = unpack_streamed(&mut &blob[..], &digest, ZSTD, &root).unwrap();
        assert_eq!(diff_id, digest_of({
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &tar);
            h
        }));
        for (name, data) in &files {
            assert_eq!(&fs::read(folder.join(name)).unwrap(), data, "{name}");
        }
        let bad = [&blob[..], b"trailing"].concat();
        let bad_digest = digest_of({
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &bad);
            h
        });
        assert!(unpack_streamed(&mut &bad[..], &bad_digest, ZSTD, &root).is_err(), "bytes after the last frame");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pax_xattrs_with_newline_and_posix_acl_unpack_into_layer() {
        // #1068: unpacking a layer whose PAX `SCHILY.xattr.*` values contain
        // `0x0a` (both `user.test = "a\nb"` and `system.posix_acl_access` for
        // gid 10 = `0a 00 00 00`) alongside `mtime` and `uid` succeeds without
        // failing on "malformed pax extension".
        let acl_gid_10: &[u8] = &[
            0x02, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff,
            0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
            0x08, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x00, 0x00,
            0x10, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
            0x20, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
        ];
        let mut b = tar::Builder::new(Vec::new());
        b.append_pax_extensions([
            ("SCHILY.xattr.system.posix_acl_access", acl_gid_10),
            ("SCHILY.xattr.user.test", &b"a\nb"[..]),
            ("mtime", &b"1700000000.5"[..]),
            ("uid", &b"0"[..]),
        ])
        .unwrap();
        let mut dh = header(0, 0o755);
        dh.set_entry_type(tar::EntryType::Directory);
        b.append_data(&mut dh, "var/log/journal/", &[][..]).unwrap();

        b.append_pax_extensions([
            ("SCHILY.xattr.user.test", &b"line1\nline2\n13 path=evil"[..]),
            ("mtime", &b"1700000001"[..]),
        ])
        .unwrap();
        b.append_data(&mut header(3, 0o644), "var/log/journal/ok", &b"hi\n"[..]).unwrap();

        let dest = scratch("pax-xattr-nl");
        untar(&b.into_inner().unwrap()[..], &dest).expect("layer with 0x0a in SCHILY.xattr must unpack");
        assert!(dest.join("var/log/journal").is_dir());
        assert!(!dest.join("evil").exists());
        assert_eq!(fs::read(dest.join("var/log/journal/ok")).unwrap(), b"hi\n");
        if let Some(got) = xattr_of(&dest.join("var/log/journal"), c"user.test") {
            assert_eq!(got, b"a\nb");
            assert_eq!(
                xattr_of(&dest.join("var/log/journal/ok"), c"user.test"),
                Some(b"line1\nline2\n13 path=evil".to_vec())
            );
        }
        let _ = fs::remove_dir_all(&dest);
    }

    static LOOP_EXT4_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn layer_unpack_surfaces_enospc_os_cause_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        // 1. Unprivileged check: `tar::Entry::unpack_in` wraps filesystem OS errors
        // inside a `"failed to unpack \`...\`"` outer error whose `Display` omits
        // `.source()`; `kiri_proto::fmt_err_chain` must surface the OS cause.
        if unsafe { libc::geteuid() } != 0 {
            let dest = scratch("unpack-eacces-chain");
            let locked = dest.join("locked");
            fs::create_dir_all(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();

            let mut b = tar::Builder::new(Vec::new());
            b.append_data(&mut header(5, 0o644), "locked/item.js", &b"hello"[..]).unwrap();
            let raw = b.into_inner().unwrap();
            let err = untar(&raw[..], &dest).expect_err("unpack into 0500 dir must fail for non-root");
            let chained = kiri_proto::fmt_err_chain(&err);
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
            let _ = fs::remove_dir_all(&dest);
            assert!(
                chained.contains("failed to unpack") && chained.contains("Permission denied"),
                "expected tar wrapper + Permission denied OS cause, got: {chained}"
            );
        }

        // 2. Root loopback full-`ext4` integration check (#1143):
        // Mount an 8 MiB loopback ext4 filesystem, stream a gzipped layer larger than
        // available space through `layers::receive` + `agent`-style formatting, verify
        // `"No space left on device"` (`os error 28`) is preserved, stream framing stays
        // aligned, `.tmp-*` staging is removed so free blocks recover, and a subsequent
        // small layer unpack succeeds on the same filesystem.
        if unsafe { libc::geteuid() } != 0 || in_user_namespace() {
            return;
        }
        let _loop_lock = LOOP_EXT4_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        struct LoopExt4Guard {
            dev_path: PathBuf,
            mnt: PathBuf,
            mounted: bool,
        }
        impl Drop for LoopExt4Guard {
            fn drop(&mut self) {
                const LOOP_CLR_FD: libc::Ioctl = 0x4C01 as libc::Ioctl;
                if self.mounted
                    && let Ok(mnt_c) = super::sys::cstr(&self.mnt)
                {
                    unsafe { libc::umount2(mnt_c.as_ptr(), libc::MNT_DETACH) };
                }
                if let Ok(dev_c) = super::sys::cstr(&self.dev_path) {
                    let fd = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                    if fd >= 0 {
                        unsafe {
                            libc::ioctl(fd, LOOP_CLR_FD, 0 as libc::c_ulong);
                            libc::close(fd);
                        }
                    }
                }
            }
        }

        let base = scratch("enospc-ext4-1143");
        let img = base.join("tiny.img");
        let mnt = base.join("mnt");
        fs::create_dir_all(&mnt).unwrap();
        {
            let f = fs::OpenOptions::new().read(true).write(true).create_new(true).open(&img).unwrap();
            f.set_len(8 * 1024 * 1024).unwrap();
        }
        let mkfs = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "/bin/mkfs.ext4", "/usr/bin/mkfs.ext4"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .expect("mkfs.ext4 must be installed when running kiri-init root tests");
        let out = std::process::Command::new(mkfs)
            .args(["-q", "-F", "-m", "0"])
            .arg(&img)
            .output()
            .unwrap();
        assert!(out.status.success(), "mkfs.ext4 failed: {}", String::from_utf8_lossy(&out.stderr));

        const LOOP_CTL_GET_FREE: libc::Ioctl = 0x4C82 as libc::Ioctl;
        const LOOP_SET_FD: libc::Ioctl = 0x4C00 as libc::Ioctl;
        let img_c = super::sys::cstr(&img).unwrap();
        let img_fd = unsafe { OwnedFd::from_raw_fd(super::sys::check(libc::open(img_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) as _, "open backing").unwrap() as _) };
        let ctl_fd = unsafe { OwnedFd::from_raw_fd(super::sys::check(libc::open(c"/dev/loop-control".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) as _, "open loop-control").unwrap() as _) };
        let mut guard = None;
        for _ in 0..32 {
            let n = unsafe { libc::ioctl(ctl_fd.as_raw_fd(), LOOP_CTL_GET_FREE, 0 as libc::c_ulong) };
            assert!(n >= 0, "LOOP_CTL_GET_FREE: {}", io::Error::last_os_error());
            let dev_path = PathBuf::from(format!("/dev/loop{n}"));
            let dev_c = super::sys::cstr(&dev_path).unwrap();
            let mut lraw = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if lraw < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                let _ = super::sys::mknod(&dev_c, libc::S_IFBLK | 0o660, 7, n as u32);
                lraw = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            }
            assert!(lraw >= 0, "open {}: {}", dev_path.display(), io::Error::last_os_error());
            let loop_fd = unsafe { OwnedFd::from_raw_fd(lraw) };
            if unsafe { libc::ioctl(loop_fd.as_raw_fd(), LOOP_SET_FD, img_fd.as_raw_fd() as libc::c_ulong) } == 0 {
                // Close `loop_fd` before `mount(2)` for Linux 6.5+ `BLK_OPEN_RESTRICT_WRITES`.
                drop(loop_fd);
                guard = Some(LoopExt4Guard { dev_path, mnt: mnt.clone(), mounted: false });
                break;
            }
        }
        drop((img_fd, ctl_fd));
        let mut guard = guard.expect("claim free loop device");
        let dev_c = super::sys::cstr(&guard.dev_path).unwrap();
        let mnt_c = super::sys::cstr(&guard.mnt).unwrap();
        super::sys::mount(&dev_c, &mnt_c, c"ext4", libc::MS_NOATIME, Some(c"noinit_itable")).unwrap();
        guard.mounted = true;

        let layers_dir = mnt.join("layers");
        fs::create_dir_all(&layers_dir).unwrap();
        let avail_blocks = |p: &Path| -> u64 {
            let f = fs::File::open(p).unwrap();
            unsafe { libc::syncfs(f.as_raw_fd()) };
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstatfs(f.as_raw_fd(), &mut st) }, 0);
            st.f_bavail as u64
        };
        let before_blocks = avail_blocks(&layers_dir);
        assert!(before_blocks > 0);

        // Build a ~10 MiB compressed tar layer that overflows the 8 MiB ext4 filesystem mid-unpack.
        let gz_blob = {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            {
                let mut tb = tar::Builder::new(&mut enc);
                let mut rng = 0x9e37_79b9_7f4a_7c15u64;
                let mut chunk = vec![0u8; 512 * 1024];
                for idx in 0..20 {
                    for slot in chunk.chunks_exact_mut(8) {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        slot.copy_from_slice(&rng.to_le_bytes());
                    }
                    let rel = format!("usr/local/lib/node_modules/npm/node_modules/pkg-{idx}/index.js");
                    tb.append_data(&mut header(chunk.len() as u64, 0o644), rel, &chunk[..]).unwrap();
                }
                tb.finish().unwrap();
            }
            enc.finish().unwrap()
        };
        let digest = digest_of({
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &gz_blob);
            h
        });
        let sentinel = b"NEXT-VSOCK-FRAME-SENTINEL-1143";
        let mut wire = Vec::with_capacity(gz_blob.len() + sentinel.len());
        wire.extend_from_slice(&gz_blob);
        wire.extend_from_slice(sentinel);
        let mut cursor = io::Cursor::new(wire);

        let err = receive(
            &mut cursor,
            &kiri_proto::LayerBegin { digest: &digest, size: gz_blob.len() as u64 },
            &layers_dir,
        )
        .expect_err("10 MiB layer unpack onto 8 MiB ext4 must fail with ENOSPC");
        let agent_msg = format!("unpack {digest}: {}", kiri_proto::fmt_err_chain(&err));
        assert!(
            agent_msg.contains("failed to unpack")
                && agent_msg.contains("No space left on device")
                && agent_msg.contains("os error 28"),
            "unpack error must include underlying ENOSPC OS error, got: {agent_msg}"
        );

        // Stream must stay aligned right at `sentinel`, `.tmp-*` staging must be gone, and free blocks must recover.
        let mut after_frame = Vec::new();
        cursor.read_to_end(&mut after_frame).unwrap();
        assert_eq!(after_frame, sentinel, "receive must drain remaining layer bytes on unpack failure");
        assert!(!present(&layers_dir, &digest));
        let leftover: Vec<_> = fs::read_dir(&layers_dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(leftover.is_empty(), "failed unpack must clean up .tmp-* staging, left: {leftover:?}");
        // Another test thread calling `fork()` without `execve` while `unpack`
        // held a chunk file open briefly retains a duplicate descriptor to the
        // unlinked orphan inode until that short-lived child exits.
        let mut after_blocks = avail_blocks(&layers_dir);
        for _ in 0..200 {
            if after_blocks + 8 >= before_blocks {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            after_blocks = avail_blocks(&layers_dir);
        }
        assert!(
            after_blocks + 8 >= before_blocks,
            "free blocks must return after staging cleanup (before={before_blocks}, after={after_blocks})"
        );

        // Subsequent small layer unpack succeeds cleanly on the same filesystem.
        let small_gz = {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            {
                let mut tb = tar::Builder::new(&mut enc);
                tb.append_data(&mut header(7, 0o644), "etc/ok", &b"works!\n"[..]).unwrap();
                tb.finish().unwrap();
            }
            enc.finish().unwrap()
        };
        let small_digest = digest_of({
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &small_gz);
            h
        });
        let stored = receive(
            &mut &small_gz[..],
            &kiri_proto::LayerBegin { digest: &small_digest, size: small_gz.len() as u64 },
            &layers_dir,
        )
        .expect("small layer unpack must succeed once failed staging was cleaned");
        assert!(present(&layers_dir, &small_digest));
        assert_eq!(stored.unpacked_bytes, 7);

        drop(guard);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn layer_unpack_drains_pending_trash_before_hitting_enospc() {
        // Exercises `drain_trash_for_space` on a real 12 MiB loopback ext4
        // filesystem when root; unprivileged runs still exercise the non-root
        // staging path on a temporary store directory.
        let nonroot_store = scratch("trash-drain-nonroot-1129");
        let nr_trash = nonroot_store.join(".trash");
        let nr_layers = nonroot_store.join("layers");
        fs::create_dir_all(nr_trash.join("reap-pending")).unwrap();
        fs::write(nr_trash.join("reap-pending/blob"), vec![b'a'; 8192]).unwrap();
        fs::create_dir_all(&nr_layers).unwrap();

        let tiny_gz = {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            {
                let mut tb = tar::Builder::new(&mut enc);
                let mut h = header(4, 0o644);
                h.set_uid(unsafe { libc::geteuid() } as u64);
                h.set_gid(unsafe { libc::getegid() } as u64);
                h.set_cksum();
                tb.append_data(&mut h, "ok.txt", &b"yes\n"[..]).unwrap();
                tb.finish().unwrap();
            }
            enc.finish().unwrap()
        };
        let tiny_digest = digest_of({
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &tiny_gz);
            h
        });
        if crate::linux::rmtree::avail_bytes_on_for_test(&nr_layers)
            .is_some_and(|avail| avail < crate::linux::rmtree::LOW_SPACE_TRASH_THRESHOLD)
        {
            receive(
                &mut &tiny_gz[..],
                &kiri_proto::LayerBegin { digest: &tiny_digest, size: tiny_gz.len() as u64 },
                &nr_layers,
            )
            .unwrap();
            assert!(!nr_trash.join("reap-pending").exists());
        } else {
            assert!(crate::linux::rmtree::drain_trash_for_space(&nr_layers, u64::MAX, false));
            assert!(!nr_trash.join("reap-pending").exists());
        }
        let _ = fs::remove_dir_all(&nonroot_store);

        if unsafe { libc::geteuid() } != 0 || in_user_namespace() {
            return;
        }
        let _loop_lock = LOOP_EXT4_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        struct LoopExt4Guard {
            dev_path: PathBuf,
            mnt: PathBuf,
            mounted: bool,
        }
        impl Drop for LoopExt4Guard {
            fn drop(&mut self) {
                const LOOP_CLR_FD: libc::Ioctl = 0x4C01 as libc::Ioctl;
                crate::linux::rmtree::stop_trash_reaper();
                if self.mounted
                    && let Ok(mnt_c) = crate::linux::sys::cstr(&self.mnt)
                {
                    unsafe { libc::umount2(mnt_c.as_ptr(), libc::MNT_DETACH) };
                }
                if let Ok(dev_c) = crate::linux::sys::cstr(&self.dev_path) {
                    let fd = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                    if fd >= 0 {
                        unsafe {
                            libc::ioctl(fd, LOOP_CLR_FD, 0 as libc::c_ulong);
                            libc::close(fd);
                        }
                    }
                }
            }
        }

        let base = scratch("trash-enospc-ext4-1129");
        let img = base.join("disk.img");
        let mnt = base.join("mnt");
        fs::create_dir_all(&mnt).unwrap();
        {
            let f = fs::OpenOptions::new().read(true).write(true).create_new(true).open(&img).unwrap();
            f.set_len(24 * 1024 * 1024).unwrap();
        }
        let mkfs = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "/bin/mkfs.ext4", "/usr/bin/mkfs.ext4"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .expect("mkfs.ext4 must be installed");
        let out = std::process::Command::new(mkfs).args(["-q", "-F", "-m", "0"]).arg(&img).output().unwrap();
        assert!(out.status.success(), "mkfs.ext4: {}", String::from_utf8_lossy(&out.stderr));

        const LOOP_CTL_GET_FREE: libc::Ioctl = 0x4C82 as libc::Ioctl;
        const LOOP_SET_FD: libc::Ioctl = 0x4C00 as libc::Ioctl;
        let img_c = crate::linux::sys::cstr(&img).unwrap();
        let img_fd = unsafe { OwnedFd::from_raw_fd(crate::linux::sys::check(libc::open(img_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) as _, "open img").unwrap() as _) };
        let ctl_fd = unsafe { OwnedFd::from_raw_fd(crate::linux::sys::check(libc::open(c"/dev/loop-control".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) as _, "open loop-control").unwrap() as _) };
        let mut guard = None;
        for _ in 0..32 {
            let n = unsafe { libc::ioctl(ctl_fd.as_raw_fd(), LOOP_CTL_GET_FREE, 0 as libc::c_ulong) };
            assert!(n >= 0);
            let dev_path = PathBuf::from(format!("/dev/loop{n}"));
            let dev_c = crate::linux::sys::cstr(&dev_path).unwrap();
            let mut lraw = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if lraw < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                let _ = crate::linux::sys::mknod(&dev_c, libc::S_IFBLK | 0o660, 7, n as u32);
                lraw = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            }
            assert!(lraw >= 0);
            let loop_fd = unsafe { OwnedFd::from_raw_fd(lraw) };
            if unsafe { libc::ioctl(loop_fd.as_raw_fd(), LOOP_SET_FD, img_fd.as_raw_fd() as libc::c_ulong) } == 0 {
                drop(loop_fd);
                guard = Some(LoopExt4Guard { dev_path, mnt: mnt.clone(), mounted: false });
                break;
            }
        }
        drop((img_fd, ctl_fd));
        let mut guard = guard.expect("claim loop device");
        crate::linux::sys::mount(&crate::linux::sys::cstr(&guard.dev_path).unwrap(), &crate::linux::sys::cstr(&guard.mnt).unwrap(), c"ext4", libc::MS_NOATIME, Some(c"noinit_itable")).unwrap();
        guard.mounted = true;

        let trash_dir = mnt.join(".trash");
        let vol_dir = mnt.join("volumes/bigvol");
        let layers_dir = mnt.join("layers");
        crate::linux::rmtree::init_trash(&trash_dir);
        fs::create_dir_all(vol_dir.join("_data")).unwrap();
        fs::create_dir_all(&layers_dir).unwrap();

        // Fill `bigvol` with 12 MiB on the 24 MiB ext4 filesystem (~6-7 MiB left free
        // after ext4 journal/metadata), stage into `.trash/reap-*`, and halt the
        // background reaper to simulate a race where `docker pull` starts before
        // `kiri-trash` has unlinked the volume.
        let payload = vec![0x5au8; 512 * 1024];
        for i in 0..24 {
            fs::write(vol_dir.join(format!("_data/chunk-{i}")), &payload).unwrap();
        }
        crate::linux::rmtree::remove_via_trash(&vol_dir, &trash_dir, std::time::Duration::ZERO).unwrap();
        crate::linux::rmtree::stop_trash_reaper();
        // Ensure a `reap-*` entry is sitting on disk holding the 12 MiB if the reaper already swept part of it.
        let staged = trash_dir.join("reap-pinned");
        if fs::read_dir(&trash_dir).unwrap().next().is_none() {
            fs::create_dir_all(&staged).unwrap();
            for i in 0..24 {
                fs::write(staged.join(format!("chunk-{i}")), &payload).unwrap();
            }
        }

        // Now unpack a 10 MiB incompressible layer via `unpack_streamed` (and `keep_opts`),
        // which would hit `ENOSPC` (~6-7 MiB free < 10 MiB) without draining `.trash` first.
        let gz_5m = {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            {
                let mut tb = tar::Builder::new(&mut enc);
                let mut rng = 0x1234_5678_9abc_def0u64;
                let mut block = vec![0u8; 512 * 1024];
                for i in 0..20 {
                    for s in block.as_chunks_mut::<8>().0 {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        *s = rng.to_le_bytes();
                    }
                    tb.append_data(&mut header(block.len() as u64, 0o644), format!("app/bin-{i}"), &block[..]).unwrap();
                }
                tb.finish().unwrap();
            }
            enc.finish().unwrap()
        };
        let digest_5m = digest_of({
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &gz_5m);
            h
        });
        let (diff_id, folder, _) = unpack_streamed(
            &mut &gz_5m[..],
            &digest_5m,
            "application/vnd.oci.image.layer.v1.tar+gzip",
            &layers_dir,
        )
        .expect("unpack_streamed must drain pending .trash instead of failing with ENOSPC");
        keep_opts(&layers_dir, &digest_5m, &folder, &diff_id, true).unwrap();
        assert!(present(&layers_dir, &digest_5m));
        assert!(fs::read_dir(&trash_dir).unwrap().next().is_none(), ".trash must be empty after drain");

        drop(guard);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn inventory_returns_only_committed_done_layers_sorted_ignoring_staging() {
        let root = scratch("inventory");
        let hex_a = "a".repeat(64);
        let hex_b = "b".repeat(64);
        let hex_c = "c".repeat(64);
        let hex_d = "d".repeat(64);
        let hex_e = "e".repeat(64);
        let diff_b = format!("sha256:{}", "1".repeat(64));

        // Legacy layer `a`: valid `.done` (empty -> empty diff_id) + directory.
        fs::create_dir_all(root.join(&hex_a)).unwrap();
        fs::write(root.join(format!("{hex_a}.done")), b"").unwrap();
        fs::write(root.join(&hex_a).join("f"), vec![b'a'; 8192]).unwrap();

        // Layer `b`: `.done` with verified diff_id, hard link counted once, symlink not followed.
        let outside = root.join("outside-file");
        fs::write(&outside, vec![b'z'; 256 * 1024]).unwrap();
        fs::create_dir_all(root.join(&hex_b)).unwrap();
        fs::write(root.join(&hex_b).join("data"), vec![b'b'; 64 * 1024]).unwrap();
        fs::hard_link(root.join(&hex_b).join("data"), root.join(&hex_b).join("link")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(&hex_b).join("sym")).unwrap();
        fs::write(root.join(format!("{hex_b}.done")), diff_b.as_bytes()).unwrap();

        // Staged layer `c`: `.staging` only, must be ignored.
        fs::create_dir_all(root.join(&hex_c)).unwrap();
        fs::write(root.join(&hex_c).join("staged"), b"pending").unwrap();
        fs::write(root.join(format!("{hex_c}.staging")), format!("sha256:{}\n1\n", "2".repeat(64))).unwrap();

        // Orphan directory `d`, orphan `.done` `e`, `.tmp-*`, `.stale-*`, non-hex, symlinked `.done`: all ignored.
        fs::create_dir_all(root.join(&hex_d)).unwrap();
        fs::write(root.join(format!("{hex_e}.done")), format!("sha256:{}", "3".repeat(64))).unwrap();
        fs::create_dir_all(root.join(format!(".tmp-{hex_a}-1-1"))).unwrap();
        fs::create_dir_all(root.join(format!(".stale-{hex_a}-1-0"))).unwrap();
        fs::create_dir_all(root.join("nothex")).unwrap();
        fs::write(root.join("nothex.done"), diff_b.as_bytes()).unwrap();
        let hex_f = "f".repeat(64);
        fs::create_dir_all(root.join(&hex_f)).unwrap();
        std::os::unix::fs::symlink(root.join(format!("{hex_b}.done")), root.join(format!("{hex_f}.done"))).unwrap();

        let got = inventory(&root).unwrap();
        assert_eq!(got.len(), 2, "only committed .done layers expected: {got:?}");
        assert_eq!(got[0].0, hex_a);
        assert_eq!(got[0].1, "");
        assert!(got[0].2 >= 8192, "expected disk blocks >= 8192, got {}", got[0].2);
        assert_eq!(got[1].0, hex_b);
        assert_eq!(got[1].1, diff_b);
        assert!((64 * 1024..256 * 1024).contains(&got[1].2), "hardlink double-counted or outside symlink followed: {}", got[1].2);

        let _ = fs::remove_dir_all(&root);
    }
}

//! Named, resumable content ingests: what containerd's `Content.Write`
//! writes into before a blob is committed (DESIGN.md 3.1).
//!
//! A client names its write with a ref (`layer-sha256:…`, any text). The
//! ref is never a path: an ingest lives at `<data>/tmp/ingest/<hex>` where
//! `<hex>` is sha256(namespace, NUL, ref), with a small JSON sidecar
//! beside it (`<hex>.json`: namespace, ref, expected digest, total, times).
//! The data is hashed as it is appended; after a restart the hash is
//! rebuilt by reading the partial file again, so a client can resume.
//!
//! One writer per ref at a time (a second gets `Unavailable`, which the Go
//! client retries). Limits (DESIGN.md 9.5): 64 ingests per namespace, 256
//! in all; a declared size or a write that would leave less than 1 GiB free
//! on the data disk is refused; an ingest nobody has written to for 10
//! minutes is aborted by the collector unless a lease holds it, and a
//! leased one after 24 hours.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};

/// Feeds a file to `hasher`; returns its length.
fn hash_file(path: &Path, hasher: &mut Sha256) -> io::Result<i64> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 256 << 10];
    let mut n = 0i64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            return Ok(n);
        }
        hasher.update(&buf[..k]);
        n += k as i64;
    }
}
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::meta::{self, Error, Nanos};

pub const MAX_PER_NAMESPACE: usize = 64;
pub const MAX_TOTAL: usize = 256;
/// Free space a write must leave on the data disk.
pub const FREE_FLOOR: u64 = 1 << 30;
/// An ingest left this long without a write is aborted (unless leased).
pub const IDLE: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// A leased ingest left this long without a write is aborted all the same,
/// so leases cannot hold the global cap forever (review 3 F8).
pub const LEASED_IDLE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
/// The longest ref accepted.
pub const MAX_REF: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Sidecar {
    namespace: String,
    r#ref: String,
    #[serde(default)]
    expected: String,
    #[serde(default)]
    total: i64,
    started: Nanos,
    updated: Nanos,
}

#[derive(Debug)]
struct Entry {
    side: Sidecar,
    offset: i64,
    hasher: Sha256,
    /// A writer has it open.
    locked: bool,
    /// Which writer: each `writer()` gets a new one, and a writer acts on
    /// the entry (and unlocks it) only while it is still its own. An abort
    /// or a commit followed by a new writer under the same ref leaves the
    /// old writer with nothing it can touch.
    generation: u64,
}

/// What `Content.Status` reports for one ingest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub r#ref: String,
    pub offset: i64,
    pub total: i64,
    pub expected: String,
    pub started: Nanos,
    pub updated: Nanos,
}

#[derive(Debug)]
pub struct Ingests {
    dir: PathBuf,
    table: Mutex<HashMap<String, Entry>>,
    generations: std::sync::atomic::AtomicU64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key(ns: &str, r: &str) -> String {
    let mut h = Sha256::new();
    h.update(ns.as_bytes());
    h.update([0]);
    h.update(r.as_bytes());
    hex(&h.finalize())
}

pub fn validate_ref(r: &str) -> Result<(), Error> {
    if r.is_empty() {
        return Err(Error::Invalid("ref must not be empty".into()));
    }
    if r.len() > MAX_REF || r.chars().any(char::is_control) {
        return Err(Error::Invalid(format!("ref {:?}: longer than {MAX_REF} bytes or not printable", r.chars().take(60).collect::<String>())));
    }
    Ok(())
}

/// Bytes free for an unprivileged writer on the filesystem holding `dir`.
pub fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills the zeroed struct; the path is NUL-terminated.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    Some((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
}

fn room_for(dir: &Path, more: u64) -> Result<(), Error> {
    if let Some(free) = free_space(dir)
        && free < more.saturating_add(FREE_FLOOR)
    {
        return Err(Error::TooMany(format!("not enough disk space: {more} bytes would leave less than 1 GiB free")));
    }
    Ok(())
}

impl Ingests {
    /// The ingests under `<data>/tmp/ingest`, reloaded: a partial file is
    /// hashed again so its writer can go on where it stopped.
    pub fn open(data: &Path) -> io::Result<Arc<Ingests>> {
        let dir = data.join("tmp").join("ingest");
        fs::create_dir_all(&dir)?;
        let mut table = HashMap::new();
        for e in fs::read_dir(&dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(k) = name.strip_suffix(".json") else { continue };
            let side: Option<Sidecar> = fs::read(e.path()).ok().and_then(|b| serde_json::from_slice(&b).ok());
            let data_file = dir.join(k);
            let ok = side.as_ref().is_some_and(|s| key(&s.namespace, &s.r#ref) == k && meta::validate_namespace(&s.namespace).is_ok());
            let (Some(side), true) = (side, ok) else {
                let _ = fs::remove_file(e.path());
                let _ = fs::remove_file(&data_file);
                continue;
            };
            let mut hasher = Sha256::new();
            let offset = hash_file(&data_file, &mut hasher).unwrap_or(0);
            table.insert(k.to_owned(), Entry { side, offset, hasher, locked: false, generation: 0 });
        }
        // Data files without a sidecar are a crash's leftovers.
        for e in fs::read_dir(&dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".json") && !table.contains_key(&name) {
                let _ = fs::remove_file(e.path());
            }
        }
        Ok(Arc::new(Ingests { dir, table: Mutex::new(table), generations: std::sync::atomic::AtomicU64::new(1) }))
    }

    /// Ingests open now, in all namespaces.
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, k: &str, side: &Sidecar) -> io::Result<()> {
        let tmp = self.dir.join(format!("{k}.json.tmp"));
        fs::write(&tmp, serde_json::to_vec(side).map_err(io::Error::other)?)?;
        fs::rename(tmp, self.dir.join(format!("{k}.json")))
    }

    fn status_of(e: &Entry) -> Status {
        Status { r#ref: e.side.r#ref.clone(), offset: e.offset, total: e.side.total, expected: e.side.expected.clone(), started: e.side.started, updated: e.side.updated }
    }

    pub fn status(&self, ns: &str, r: &str) -> Option<Status> {
        self.lock().get(&key(ns, r)).filter(|e| e.side.namespace == ns).map(Self::status_of)
    }

    pub fn list(&self, ns: &str) -> Vec<Status> {
        let mut v: Vec<Status> = self.lock().values().filter(|e| e.side.namespace == ns).map(Self::status_of).collect();
        v.sort_by(|a, b| a.r#ref.cmp(&b.r#ref));
        v
    }

    /// Opens (or resumes) the ingest `r` for writing.
    pub fn writer(self: &Arc<Self>, ns: &str, r: &str, total: i64, expected: &str) -> Result<Writer, Error> {
        validate_ref(r)?;
        if !expected.is_empty() {
            kiri_image::store::digest_hex(expected).map_err(|e| Error::Invalid(e.to_string()))?;
        }
        if total < 0 || total as u64 > kiri_image::oci::MAX_BLOB {
            return Err(Error::Invalid(format!("total {total} out of range")));
        }
        let k = key(ns, r);
        let generation = self.generations.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut t = self.lock();
        if let Some(e) = t.get_mut(&k) {
            if e.locked {
                return Err(Error::Unavailable(format!("ref {r} locked: unavailable")));
            }
            e.locked = true;
            e.generation = generation;
            if total > 0 {
                e.side.total = total;
            }
            if !expected.is_empty() {
                e.side.expected = expected.to_owned();
            }
            let side = e.side.clone();
            drop(t);
            let file = File::options().append(true).open(self.dir.join(&k)).or_else(|_| File::create(self.dir.join(&k)));
            return match file {
                Ok(file) => Ok(Writer { ingests: self.clone(), key: k, generation, file: Some(file), r#ref: r.to_owned(), _side: side }),
                Err(e) => {
                    self.unlock(&k, generation);
                    Err(e.into())
                }
            };
        }
        let mine = t.values().filter(|e| e.side.namespace == ns).count();
        if mine >= MAX_PER_NAMESPACE || t.len() >= MAX_TOTAL {
            return Err(Error::TooMany(format!("too many content writes in progress ({mine} in this namespace, {} in all; at most {MAX_PER_NAMESPACE} and {MAX_TOTAL})", t.len())));
        }
        room_for(&self.dir, total.max(0) as u64)?;
        let now = meta::now();
        let side = Sidecar { namespace: ns.to_owned(), r#ref: r.to_owned(), expected: expected.to_owned(), total, started: now, updated: now };
        // A new file, never one an earlier writer of this ref may still hold.
        let _ = fs::remove_file(self.dir.join(&k));
        let file = File::options().write(true).create_new(true).open(self.dir.join(&k))?;
        if let Err(e) = self.save(&k, &side) {
            let _ = fs::remove_file(self.dir.join(&k));
            return Err(e.into());
        }
        t.insert(k.clone(), Entry { side: side.clone(), offset: 0, hasher: Sha256::new(), locked: true, generation });
        Ok(Writer { ingests: self.clone(), key: k, generation, file: Some(file), r#ref: r.to_owned(), _side: side })
    }

    /// Unlocks `k` if writer `generation` still holds it.
    fn unlock(&self, k: &str, generation: u64) {
        if let Some(e) = self.lock().get_mut(k).filter(|e| e.generation == generation) {
            e.locked = false;
        }
    }

    fn remove(&self, k: &str) {
        self.lock().remove(k);
        let _ = fs::remove_file(self.dir.join(k));
        let _ = fs::remove_file(self.dir.join(format!("{k}.json")));
    }

    /// `Content.Abort`. A writer still holding it fails on its next write.
    pub fn abort(&self, ns: &str, r: &str) -> Result<(), Error> {
        let k = key(ns, r);
        if !self.lock().get(&k).is_some_and(|e| e.side.namespace == ns) {
            return Err(Error::NotFound(format!("ingest {r}: not found")));
        }
        self.remove(&k);
        Ok(())
    }

    /// Aborts ingests idle for longer than [`IDLE`] that no writer holds
    /// and `keep` (leased ingests) does not name. Returns how many went.
    pub fn sweep(&self, keep: &dyn Fn(&str, &str) -> bool, now: Nanos) -> usize {
        let (idle, leased_idle) = (IDLE.as_nanos() as u64, LEASED_IDLE.as_nanos() as u64);
        let gone: Vec<String> = self
            .lock()
            .iter()
            .filter(|(_, e)| {
                let quiet = now.saturating_sub(e.side.updated);
                !e.locked && quiet > idle && (quiet > leased_idle || !keep(&e.side.namespace, &e.side.r#ref))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            self.remove(k);
        }
        self.remove_strays();
        gone.len()
    }

    /// Removes files in the ingest directory that no ingest owns: a data
    /// file or sidecar left by a writer that lost a race, or a sidecar a
    /// late write saved after its ingest was aborted. Until now only a
    /// restart (`open`) removed them. Under the table lock, so a writer
    /// being opened (which makes its files under that lock) is never seen
    /// half made.
    fn remove_strays(&self) {
        let t = self.lock();
        let Ok(dir) = fs::read_dir(&self.dir) else { return };
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let k = name.strip_suffix(".json.tmp").or_else(|| name.strip_suffix(".json")).unwrap_or(&name);
            if !t.contains_key(k) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// One writer's hold on an ingest; dropping it lets another writer in.
#[derive(Debug)]
pub struct Writer {
    ingests: Arc<Ingests>,
    key: String,
    generation: u64,
    file: Option<File>,
    pub r#ref: String,
    _side: Sidecar,
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.ingests.unlock(&self.key, self.generation);
    }
}

impl Writer {
    fn entry<T>(&self, f: impl FnOnce(&mut Entry) -> T) -> Result<T, Error> {
        let mut t = self.ingests.lock();
        let e = t
            .get_mut(&self.key)
            .filter(|e| e.locked && e.generation == self.generation)
            .ok_or_else(|| Error::NotFound(format!("ingest {}: aborted", self.r#ref)))?;
        Ok(f(e))
    }

    pub fn status(&self) -> Result<Status, Error> {
        self.entry(|e| Ingests::status_of(e))
    }

    /// The digest of what has been written so far.
    pub fn digest(&self) -> Result<String, Error> {
        self.entry(|e| format!("sha256:{}", hex(&e.hasher.clone().finalize())))
    }

    pub fn set_total(&self, total: i64) -> Result<(), Error> {
        if total < 0 || total as u64 > kiri_image::oci::MAX_BLOB {
            return Err(Error::Invalid(format!("total {total} out of range")));
        }
        self.entry(|e| e.side.total = total)
    }

    /// Back to nothing written (`offset = 0` on a write).
    pub fn truncate(&mut self) -> Result<(), Error> {
        // Still this writer's, before the file is touched.
        self.entry(|_| ())?;
        let f = self.file.as_mut().ok_or_else(|| Error::Io("closed".into()))?;
        f.set_len(0)?;
        f.seek(io::SeekFrom::Start(0))?;
        self.entry(|e| {
            e.offset = 0;
            e.hasher = Sha256::new();
            e.side.updated = meta::now();
        })
    }

    /// Appends `data`. Refused past a declared total or into the last GiB.
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let (offset, total) = self.entry(|e| (e.offset, e.side.total))?;
        if total > 0 && offset + data.len() as i64 > total {
            return Err(Error::Invalid(format!("write of {} bytes at {offset} goes past the declared size {total}", data.len())));
        }
        if offset as u64 + data.len() as u64 > kiri_image::oci::MAX_BLOB {
            return Err(Error::Invalid("content too large".into()));
        }
        room_for(&self.ingests.dir, data.len() as u64)?;
        let f = self.file.as_mut().ok_or_else(|| Error::Io("closed".into()))?;
        f.write_all(data)?;
        let side = self.entry(|e| {
            e.offset += data.len() as i64;
            e.hasher.update(data);
            e.side.updated = meta::now();
            e.side.clone()
        })?;
        // The sidecar's time matters for idle aborts; once a second is plenty.
        if side.updated.saturating_sub(self._side.updated) > 1_000_000_000 {
            let _ = self.ingests.save(&self.key, &side);
            self._side = side;
        }
        Ok(())
    }

    /// Verifies size and digest, then moves the data into the blob store.
    /// Returns (digest, size). On a mismatch the ingest stays, for the
    /// client to truncate or abort.
    pub fn commit(mut self, store: &kiri_image::Store, total: i64, expected: &str) -> Result<(String, i64), Error> {
        let (offset, digest, want_total, want) = self.entry(|e| (e.offset, format!("sha256:{}", hex(&e.hasher.clone().finalize())), e.side.total, e.side.expected.clone()))?;
        let total = if total > 0 { total } else { want_total };
        let expected = if expected.is_empty() { want } else { expected.to_owned() };
        if total > 0 && total != offset {
            return Err(Error::Precondition(format!("unexpected commit size {offset}, expected {total}: failed precondition")));
        }
        if !expected.is_empty() && expected != digest {
            return Err(Error::Precondition(format!("unexpected commit digest {digest}, expected {expected}: failed precondition")));
        }
        let f = self.file.take().ok_or_else(|| Error::Io("closed".into()))?;
        f.sync_all()?;
        drop(f);
        let dest = store.blob_path(&digest).map_err(|e| Error::Invalid(e.to_string()))?;
        let src = self.ingests.dir.join(&self.key);
        // Under the table lock and only while the entry is still this
        // writer's: an abort and a new writer under the same ref would have
        // put another writer's file at `src`.
        let mut t = self.ingests.lock();
        if !t.get(&self.key).is_some_and(|e| e.locked && e.generation == self.generation) {
            return Err(Error::NotFound(format!("ingest {}: aborted", self.r#ref)));
        }
        if fs::metadata(&dest).is_ok_and(|m| m.len() == offset as u64) {
            // Another writer (two imports of one tar) committed the same
            // blob first: this copy is not needed, and nothing else
            // would ever remove it.
            store.touch(&digest);
            let _ = fs::remove_file(&src);
        } else {
            // Read-only from here on: the store's blobs are never rewritten.
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&src, fs::Permissions::from_mode(0o444))?;
            fs::rename(&src, &dest)?;
        }
        t.remove(&self.key);
        let _ = fs::remove_file(self.ingests.dir.join(format!("{}.json", self.key)));
        drop(t);
        Ok((digest, offset))
    }

    /// Reads back what was written (tests).
    #[cfg(test)]
    fn contents(&self) -> Vec<u8> {
        let mut v = Vec::new();
        File::open(self.ingests.dir.join(&self.key)).unwrap().read_to_end(&mut v).unwrap();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-ingest-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn write_resume_and_commit() {
        let d = scratch("commit");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let data = b"hello content";
        let digest = kiri_image::store::sha256_digest(data);
        let mut w = ing.writer("default", "layer-x", data.len() as i64, &digest).unwrap();
        assert!(matches!(ing.writer("default", "layer-x", 0, ""), Err(Error::Unavailable(_))), "one writer per ref");
        w.write(&data[..5]).unwrap();
        assert_eq!(w.contents(), b"hello");
        drop(w);
        // A restart: the hash is rebuilt from the file.
        drop(ing);
        let ing = Ingests::open(&d).unwrap();
        assert_eq!(ing.status("default", "layer-x").unwrap().offset, 5);
        assert!(ing.status("other", "layer-x").is_none(), "namespaces apart");
        let mut w = ing.writer("default", "layer-x", 0, "").unwrap();
        assert!(w.write(b" content and more").is_err(), "past the declared size");
        w.write(&data[5..]).unwrap();
        let (got, size) = w.commit(&store, 0, "").unwrap();
        assert_eq!((got.as_str(), size), (digest.as_str(), data.len() as i64));
        assert!(store.has_blob(&digest, data.len() as u64));
        assert!(ing.status("default", "layer-x").is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_wrong_digest_or_size_does_not_commit() {
        let d = scratch("bad");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let mut w = ing.writer("default", "r", 0, "").unwrap();
        w.write(b"abc").unwrap();
        let other = kiri_image::store::sha256_digest(b"xyz");
        let w = match w.commit(&store, 0, &other) {
            Err(Error::Precondition(_)) => ing.writer("default", "r", 0, "").unwrap(),
            r => panic!("{r:?}"),
        };
        assert!(matches!(w.commit(&store, 4, ""), Err(Error::Precondition(_))));
        assert!(store.blobs().unwrap().is_empty());
        ing.abort("default", "r").unwrap();
        assert!(matches!(ing.abort("default", "r"), Err(Error::NotFound(_))));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refs_are_never_paths_and_counts_are_capped() {
        let d = scratch("caps");
        let ing = Ingests::open(&d).unwrap();
        for r in ["../../etc/passwd", "/abs", "a/../../b", "..", "x\0y"] {
            match ing.writer("default", r, 0, "") {
                Ok(w) => {
                    // Any text is a ref; it only ever names a hashed file.
                    let files: Vec<String> = fs::read_dir(d.join("tmp/ingest")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
                    assert!(files.iter().all(|f| f.trim_end_matches(".json").len() == 64 && !f.contains('/')), "{files:?}");
                    drop(w);
                    ing.abort("default", r).unwrap();
                }
                Err(e) => assert!(matches!(e, Error::Invalid(_)), "{r:?}: {e:?}"),
            }
        }
        assert!(ing.writer("default", &"r".repeat(MAX_REF + 1), 0, "").is_err());
        assert!(ing.writer("default", "r", 0, "sha256:../x").is_err());
        assert!(matches!(ing.writer("default", "huge", 1 << 50, ""), Err(Error::Invalid(_) | Error::TooMany(_))));
        let held: Vec<Writer> = (0..MAX_PER_NAMESPACE).map(|i| ing.writer("default", &format!("w{i}"), 0, "").unwrap()).collect();
        assert!(matches!(ing.writer("default", "one-more", 0, ""), Err(Error::TooMany(_))));
        assert!(ing.writer("other", "fine", 0, "").is_ok());
        drop(held);
        assert_eq!(ing.sweep(&|_, _| false, meta::now()), 0, "not idle yet");
        assert_eq!(ing.sweep(&|_, r| r == "w0", meta::now() + IDLE.as_nanos() as u64 + 1), MAX_PER_NAMESPACE, "idle ones go, the leased one stays");
        assert!(ing.status("default", "w0").is_some());
        assert_eq!(ing.sweep(&|_, r| r == "w0", meta::now() + LEASED_IDLE.as_nanos() as u64 + 1), 1, "a lease holds an idle ingest for ever");
        assert!(ing.status("default", "w0").is_none());
        fs::remove_dir_all(&d).unwrap();
    }
    fn files(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(d.join("tmp/ingest")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    #[test]
    fn a_second_copy_of_a_committed_blob_leaves_no_file() {
        // Gate 3: two imports of one tar each wrote the same blob under
        // their own ref; the one that committed second kept its data file
        // in tmp/ingest with no sidecar, which only a restart removed.
        let d = scratch("dup");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let data = b"one layer, imported twice";
        let digest = kiri_image::store::sha256_digest(data);
        let mut a = ing.writer("default", "import-a", 0, &digest).unwrap();
        let mut b = ing.writer("default", "import-b", 0, &digest).unwrap();
        a.write(data).unwrap();
        b.write(data).unwrap();
        a.commit(&store, 0, "").unwrap();
        b.commit(&store, 0, "").unwrap();
        assert!(store.has_blob(&digest, data.len() as u64));
        assert_eq!(files(&d), Vec::<String>::new(), "an ingest file outlived its commit");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_sweep_removes_files_no_ingest_owns() {
        let d = scratch("strays");
        let ing = Ingests::open(&d).unwrap();
        let mut live = ing.writer("default", "live", 0, "").unwrap();
        live.write(b"kept").unwrap();
        let dir = d.join("tmp/ingest");
        let stray = "ab".repeat(32);
        fs::write(dir.join(&stray), b"left over").unwrap();
        fs::write(dir.join(format!("{stray}.json")), b"{}").unwrap();
        fs::write(dir.join(format!("{stray}.json.tmp")), b"{}").unwrap();
        assert_eq!(ing.sweep(&|_, _| false, meta::now()), 0);
        let k = key("default", "live");
        assert_eq!(files(&d), vec![k.clone(), format!("{k}.json")], "strays stay or the live ingest went");
        live.write(b" and more").unwrap();
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_aborted_or_finished_writer_cannot_reach_another_writers_ingest() {
        // Review 3 F2: abort under a live writer, whose drop then unlocked
        // the next writer's entry, let two writers share one ingest file; once
        // one committed it, the other rewrote the verified blob.
        let d = scratch("race");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let real = b"the real layer bytes";
        let t = kiri_image::store::sha256_digest(real);
        let mut a = ing.writer("default", "R", 0, "").unwrap();
        let _ = ing.abort("default", "R");
        let c = ing.writer("default", "R", 0, "").ok();
        // The aborted writer is dead: it touches nothing any more.
        assert!(a.write(b"x").is_err() && a.truncate().is_err(), "an aborted writer still writes");
        drop(a);
        let dd = ing.writer("default", "R", 0, "").ok();
        assert!(!(c.is_some() && dd.is_some()), "two writers hold one ingest");
        let (Some(mut c), mut dd) = (c, dd) else { panic!("abort then write must give a fresh writer") };
        c.write(real).unwrap();
        c.commit(&store, 0, &t).unwrap();
        let _e = ing.writer("default", "R", 0, "").map(|mut e| e.write(b"1"));
        if let Some(dd) = dd.as_mut() {
            let _ = dd.truncate();
            let _ = dd.write(b"EVIL EVIL EVIL EVIL!");
        }
        let blob = store.blob_path(&t).unwrap();
        assert_eq!(fs::read(&blob).unwrap(), real, "a committed blob was rewritten");
        assert!(fs::metadata(&blob).unwrap().permissions().readonly(), "a committed blob stays writable");
        fs::remove_dir_all(&d).unwrap();
    }
}

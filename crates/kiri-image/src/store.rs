//! Content-addressed blob store and the image index on the host.
//!
//! Layout under the data directory:
//!
//! ```text
//! blobs/sha256/<hex>     compressed layers, configs, manifests and indexes,
//!                        exactly as the registry served them
//! images.json            the image index
//! images.lock            held while the index is read, changed and rewritten
//! tmp/                   in-flight downloads, renamed into blobs/ once verified
//! ```
//!
//! The index is only ever replaced whole, by renaming a finished temporary
//! file over it, so a reader sees the old index or the new one, never a mix.
//! A change reads the index and writes it back with the lock held, so two
//! pulls or builds finishing together cannot lose each other's image. An
//! index that does not parse (written by an older Kiri, or damaged) is moved
//! aside as `images.json.corrupt-*` and what can be read from it is kept.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// The most an image config may be: real ones are a few KB.
pub const MAX_CONFIG: u64 = 16 << 20;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::reference::Reference;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Layer {
    pub digest: String,
    pub size: u64,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpacked_bytes: Option<u64>,
}

impl Layer {
    pub fn new(digest: String, size: u64, media_type: String) -> Self {
        Self { digest, size, media_type, diff_id: None, unpacked_bytes: None }
    }
}

/// What a container needs from the image config to start.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunConfig {
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub working_dir: String,
    #[serde(default)]
    pub user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Image {
    /// Short reference, e.g. `alpine:latest`.
    pub name: String,
    /// Digest of the platform manifest.
    pub digest: String,
    /// Digest of the multi-arch index the manifest was picked from, when the
    /// registry served one. Docker lists it in RepoDigests, and a pull by
    /// that digest must find the image by it.
    #[serde(default)]
    pub index_digest: Option<String>,
    pub config_digest: String,
    pub layers: Vec<Layer>,
    /// Compressed size of all layers, which is what `docker images` reports too.
    pub size: u64,
    pub platform: String,
    /// When the image was built, as written in its config (RFC 3339).
    #[serde(default)]
    pub created: String,
    /// Unix seconds when this image was pulled.
    pub pulled_at: u64,
    pub config: RunConfig,
    /// The Docker Hub mirror (`host[:port]`) a pull took the image from,
    /// when it did not come from the registry its name says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<String>,
}

impl Image {
    /// The repository part of `name`: `alpine`, `ghcr.io/o/r`.
    pub fn repo(&self) -> &str {
        if let Some((repo, _)) = self.name.split_once('@') {
            return repo;
        }
        match self.name.rsplit_once(':') {
            Some((repo, tag)) if !tag.contains('/') => repo,
            _ => &self.name,
        }
    }

    /// `repo@digest` as Docker shows it, by the index's digest if there was one.
    /// None for an image no registry has yet (built, loaded, committed, tagged
    /// for another repository): its digest is its config's, which a manifest's
    /// can never be, as the manifest holds it.
    pub fn repo_digest(&self) -> Option<String> {
        let d = self.index_digest.as_deref().unwrap_or(&self.digest);
        (d != self.config_digest).then(|| format!("{}@{d}", self.repo()))
    }

    /// This image under another name (`docker tag`). Its registry digests
    /// belong to its repository: in another one it has none until a push.
    pub fn tagged(&self, name: String) -> Image {
        let mut i = Image { name, ..self.clone() };
        if i.repo() != self.repo() {
            i.digest = self.config_digest.clone();
            i.index_digest = None;
        }
        i
    }

    /// True if `r` names this image: its name, or a digest of its repository
    /// that is the image's manifest or the index it came from.
    pub fn matches(&self, r: &Reference) -> bool {
        if !r.is_digest() {
            return self.name == r.short();
        }
        let same_repo = Reference::parse(&self.name).is_ok_and(|n| n.registry == r.registry && n.repository == r.repository);
        same_repo && (self.digest == r.reference || self.index_digest.as_deref() == Some(r.reference.as_str()))
    }

    /// Every blob digest this image record owns in the store: its config,
    /// its layers, and (when pulled from a registry) its raw manifest and
    /// multi-arch index blobs so Kiri's build mirror can serve exact
    /// digest-verified bytes.
    pub fn referenced_digests(&self) -> impl Iterator<Item = &str> {
        let manifest = (self.digest != self.config_digest).then_some(self.digest.as_str());
        std::iter::once(self.config_digest.as_str())
            .chain(manifest)
            .chain(self.index_digest.as_deref())
            .chain(self.layers.iter().map(|l| l.digest.as_str()))
    }
}

#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    /// Loaded on first use, so opening a store reads nothing.
    stamps: SharedStamps,
    hashed: AtomicU64,
    /// The stamps of the unpacked layer tars ([`Store::layer_tar`]), in
    /// `layer-tars/stamps`, loaded on first use.
    tar_stamps: SharedStamps,
    /// How many layer tars this store has unpacked.
    tars_made: AtomicU64,
    /// Whether the native builder uses this store ([`Store::use_native_checks`]).
    native: std::sync::atomic::AtomicBool,
    /// Optional per-store cap override (bytes) for `layer-tars/`; when `None`,
    /// uses `KIRI_LAYER_TAR_CACHE_MB` or [`DEFAULT_LAYER_TAR_CAP_BYTES`].
    layer_tar_cap: Mutex<Option<u64>>,
}

/// Default cap on cached unpacked layer tars in `layer-tars/` (1 GiB).
pub const DEFAULT_LAYER_TAR_CAP_BYTES: u64 = 1 << 30;
/// Environment variable overriding the `layer-tars/` cache cap in MiB.
const LAYER_TAR_CAP_ENV: &str = "KIRI_LAYER_TAR_CACHE_MB";

/// Where the unpacked tars of compressed layer blobs are kept
/// ([`Store::layer_tar`]), one file per blob, named as the blob is.
const LAYER_TARS: &str = "layer-tars";
/// Where zero-copy layer blobs written by `kiri-forge worker` are staged on
/// the store's own filesystem before atomic rename into `blobs/sha256/`.
const INGEST_DIR: &str = "ingest";
/// Persistent 32-hex identity of the guest layer store last reconciled with
/// this host image index.
const GUEST_STORE_ID_FILE: &str = "guest-store-id";

/// Result of reconciling `images.json` against the guest's live `LayerInventory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub previous_store_id: Option<String>,
    pub store_id_changed: bool,
    pub removed: Vec<Image>,
}

type SharedStamps = std::sync::Arc<Mutex<Option<crate::stamps::Stamps>>>;

fn with_stamps<T>(stamps: &SharedStamps, root: &Path, f: impl FnOnce(&mut crate::stamps::Stamps) -> T) -> T {
    with_stamps_at(stamps, &root.join("blobs/stamps"), f)
}

fn with_stamps_at<T>(stamps: &SharedStamps, file: &Path, f: impl FnOnce(&mut crate::stamps::Stamps) -> T) -> T {
    let mut s = stamps.lock().unwrap_or_else(|e| e.into_inner());
    f(s.get_or_insert_with(|| crate::stamps::Stamps::load(file.to_path_buf())))
}

/// One lock per layer tar being made, so two builds needing the same one
/// unpack it once.
static MAKING_TARS: Mutex<std::collections::BTreeMap<String, std::sync::Arc<Mutex<()>>>> = Mutex::new(std::collections::BTreeMap::new());

/// Records that the blob at `path`, as it is now, holds what its name says.
fn stamp_blob(stamps: &SharedStamps, root: &Path, hex: &str, path: &Path, diff_id: Option<String>) {
    if let Ok(stat) = crate::stamps::Stat::of(path) {
        with_stamps(stamps, root, |s| {
            let diff_id = diff_id.or_else(|| s.get(hex).and_then(|old| old.diff_id.clone()));
            s.set(hex, crate::stamps::Stamp { stat, diff_id });
        });
    }
}

/// The diff_ids the store has seen blobs unpack to, recorded in their
/// stamps ([`Store::diff_ids`]): a handle that outlives a borrow of the
/// store, for a pull's unpack on the way.
#[derive(Debug, Clone)]
pub struct DiffIds {
    stamps: SharedStamps,
    root: PathBuf,
}

impl DiffIds {
    /// The diff_id the blob `digest` was seen to unpack to, while the blob
    /// is still the file it was seen as (its stat is its stamp's).
    pub fn get(&self, digest: &str) -> Option<String> {
        let hex = digest_hex(digest).ok()?;
        let stat = crate::stamps::Stat::of(&self.root.join("blobs/sha256").join(hex)).ok()?;
        with_stamps(&self.stamps, &self.root, |s| s.get(hex).filter(|st| st.stat == stat).and_then(|st| st.diff_id.clone()))
    }

    /// Records that the blob `digest` unpacks to `diff_id`, as computed
    /// from its bytes (never as some config claims it). Only on a blob
    /// stamped as whole and unchanged since: this adds to a stamp, it never
    /// makes one.
    pub fn record(&self, digest: &str, diff_id: &str) {
        let (Ok(hex), Ok(_)) = (digest_hex(digest), digest_hex(diff_id)) else { return };
        let Ok(stat) = crate::stamps::Stat::of(&self.root.join("blobs/sha256").join(hex)) else { return };
        with_stamps(&self.stamps, &self.root, |s| {
            if s.get(hex).is_some_and(|st| st.stat == stat) {
                s.set(hex, crate::stamps::Stamp { stat, diff_id: Some(diff_id.to_owned()) });
            }
        });
    }
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Serializes index changes between the threads of this process; the lock
/// file does it between processes (the CLI opens the store too).
static INDEX_LOCK: Mutex<()> = Mutex::new(());

/// Taken around a blob's rename into place by a writer that holds it
/// ([`BlobWriter::finish_pinned`], [`Ingest::finish_pinned`]), around taking a
/// hold ([`Store::pin`], [`Store::pin_existing`], [`Store::hold_image`]), and
/// around a removal's check of the holds and its delete (or a damaged blob's
/// removal), so none of them ever interleave.
static BLOB_LOCK: Mutex<()> = Mutex::new(());

/// Blobs something in this process is using that an image's removal must
/// not delete (a save or a push still sending them, a load until its images
/// are recorded, or a build reading from the step cache), by path, with how
/// many hold each. One table for the process, so every `Store` of one folder
/// shares it.
static PINNED: Mutex<std::collections::BTreeMap<PathBuf, usize>> = Mutex::new(std::collections::BTreeMap::new());

/// A blob kept from deletion until this is dropped ([`Store::pin`]).
#[derive(Debug)]
pub struct Pin(Option<PathBuf>);

impl Pin {
    fn take(path: PathBuf) -> Pin {
        *PINNED.lock().unwrap_or_else(|e| e.into_inner()).entry(path.clone()).or_insert(0) += 1;
        Pin(Some(path))
    }
}
impl Drop for Pin {
    fn drop(&mut self) {
        let Some(p) = self.0.take() else { return };
        let mut m = PINNED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&p) {
            *n -= 1;
            if *n == 0 {
                m.remove(&p);
            }
        }
    }
}

fn pinned(p: &Path) -> bool {
    PINNED.lock().unwrap_or_else(|e| e.into_inner()).contains_key(p)
}

/// What holds blobs besides Docker's images, per store folder: the daemon's
/// containerd namespaces (crates/kiri/src/daemon/gc.rs). Given the blobs a
/// removal is about to delete, it answers the ones it holds; those stay, and
/// its collector deletes them once nothing holds them.
pub type Keeper = std::sync::Arc<dyn Fn(&[String]) -> std::collections::HashSet<String> + Send + Sync>;
static KEEPERS: Mutex<std::collections::BTreeMap<PathBuf, Keeper>> = Mutex::new(std::collections::BTreeMap::new());

/// Where the program writes error-level lines.
pub type ErrorLog = fn(&str);
static ERROR_LOG: OnceLock<ErrorLog> = OnceLock::new();

/// Called once by the daemon, so a damaged index is reported in its log.
pub fn set_error_log(f: ErrorLog) {
    let _ = ERROR_LOG.set(f);
}

fn log_error(message: &str) {
    match ERROR_LOG.get() {
        Some(log) => log(message),
        None => eprintln!("kiri: {message}"),
    }
}

/// Held while the index is changed. The file goes first so the process-wide
/// lock is the last one released.
#[derive(Debug)]
struct IndexLock {
    _file: Option<File>,
    _guard: MutexGuard<'static, ()>,
}

/// What `images.json` holds.
enum Index {
    Valid(Vec<Image>),
    Corrupt(Vec<u8>, serde_json::Error),
}

/// The images that can still be read from a damaged index, see
/// [`crate::jsonfile::salvage`].
fn salvage(bytes: &[u8]) -> Vec<Image> {
    crate::jsonfile::salvage(bytes)
}

/// The name of every image record in an index, damaged or not, including a
/// record cut short after its name: what a person needs to know was lost.
/// A record's `name` is its first field, so only a `"name"` right after a
/// record's `{` (itself after `[` or `,`) counts, not a label called name.
fn record_names(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let before = |end: usize| text[..end].trim_end().chars().next_back();
    let mut names = Vec::new();
    for (at, _) in text.match_indices("\"name\"") {
        let brace = text[..at].trim_end().len();
        if before(brace) != Some('{') || !matches!(before(brace - 1), Some('[' | ',')) {
            continue;
        }
        let Some(value) = text[at + 6..].trim_start().strip_prefix(':') else { continue };
        if let Some(Ok(name)) = serde_json::Deserializer::from_str(value).into_iter::<String>().next() {
            names.push(name);
        }
    }
    names
}

/// The images a damaged index held that are not in `images`.
fn missing(bytes: &[u8], images: &[Image]) -> Vec<String> {
    let mut names = record_names(bytes);
    names.retain(|n| !images.iter().any(|i| &i.name == n));
    names.dedup();
    names
}

/// The copies of damaged indexes kept beside `images.json`, and the images
/// they name that the index no longer has. See [`Store::index_damage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDamage {
    pub copies: Vec<PathBuf>,
    pub missing: Vec<String>,
}

/// The filesystem-safe hexadecimal part of a SHA-256 digest.
pub fn digest_hex(digest: &str) -> io::Result<&str> {
    let h = digest.strip_prefix("sha256:").unwrap_or_default();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid sha256 digest {digest:?}")));
    }
    Ok(h)
}

impl Store {
    /// The data directory: `KIRI_DATA_DIR` if set, else the folder chosen
    /// in Settings → Storage (`~/.kiri/storage.json`, see
    /// [`crate::storage`]), else [`Store::os_default_root`]. A chosen folder
    /// without its marker (a drive that isn't connected) is an error that
    /// [`crate::storage::unavailable`] recognises, never a fresh folder.
    pub fn default_root() -> io::Result<PathBuf> {
        if let Some(dir) = std::env::var_os("KIRI_DATA_DIR") {
            return Ok(PathBuf::from(dir));
        }
        crate::storage::resolve(crate::storage::read()?, Self::os_default_root()?)
    }

    /// The per-user data directory when nothing else is chosen:
    /// `~/Library/Application Support/Kiri` on macOS, `$XDG_DATA_HOME/kiri`
    /// (or `~/.local/share/kiri`) elsewhere.
    pub fn os_default_root() -> io::Result<PathBuf> {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| io::Error::other("HOME is not set"))?;
        Ok(if cfg!(target_os = "macos") {
            home.join("Library/Application Support/Kiri")
        } else if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            PathBuf::from(xdg).join("kiri")
        } else {
            home.join(".local/share/kiri")
        })
    }

    pub fn open(root: impl Into<PathBuf>) -> io::Result<Store> {
        let root = root.into();
        let blobs = root.join("blobs/sha256");
        if !blobs.is_dir() {
            fs::create_dir_all(blobs)?;
        }
        let tmp = root.join("tmp");
        if !tmp.is_dir() {
            fs::create_dir_all(tmp)?;
        }
        let ingest = root.join(INGEST_DIR);
        if !ingest.is_dir() {
            fs::create_dir_all(ingest)?;
        }
        Ok(Store {
            root,
            stamps: SharedStamps::default(),
            hashed: AtomicU64::new(0),
            tar_stamps: SharedStamps::default(),
            tars_made: AtomicU64::new(0),
            native: std::sync::atomic::AtomicBool::new(false),
            layer_tar_cap: Mutex::new(None),
        })
    }

    /// Turns on what only the native builder needs, for the rest of this
    /// process: a blob's content is checked against its digest before it
    /// is relied on (once, then trusted while its stat matches its stamp),
    /// plain-tar layers leave gzipped as BuildKit's do, pulled layers
    /// unpack on the way, and the start-up check looks at the images'
    /// blobs. Off (the default, the builder switched off), the store reads,
    /// sends, saves and pushes blobs as it did before the builder existed:
    /// presence and size, nothing read whole.
    pub fn use_native_checks(&self) {
        self.native.store(true, Ordering::Relaxed);
    }

    /// The diff_ids seen for this store's blobs ([`DiffIds`]).
    pub fn diff_ids(&self) -> DiffIds {
        DiffIds { stamps: self.stamps.clone(), root: self.root.clone() }
    }

    /// Whether [`Store::use_native_checks`] was called.
    pub fn native_checks(&self) -> bool {
        self.native.load(Ordering::Relaxed)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// An image config, read whole for parsing. Configs are small JSON; a
    /// registry could serve a huge blob under that name, so anything over
    /// `MAX_CONFIG` is refused rather than loaded into memory.
    pub fn read_config(&self, digest: &str) -> std::io::Result<Vec<u8>> {
        let _pin = self.pin(digest);
        let path = self.blob_path(digest)?;
        let len = std::fs::metadata(&path)?.len();
        if len > MAX_CONFIG {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("image config {digest} is {len} bytes; the limit is {MAX_CONFIG}")));
        }
        std::fs::read(path)
    }

    /// A manifest or index, read whole for parsing; refused over
    /// [`crate::oci::MAX_MANIFEST`].
    pub fn read_manifest(&self, digest: &str) -> io::Result<Vec<u8>> {
        let path = self.blob_path(digest)?;
        let len = fs::metadata(&path)?.len();
        if len > crate::oci::MAX_MANIFEST {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("manifest {digest} is {len} bytes; the limit is {}", crate::oci::MAX_MANIFEST)));
        }
        fs::read(path)
    }

    /// Stores `bytes` under their digest (a manifest, a config). Returns the digest.
    pub fn put_blob(&self, bytes: &[u8]) -> io::Result<String> {
        let digest = sha256_digest(bytes);
        if self.has_blob(&digest, bytes.len() as u64) {
            self.touch(&digest);
            return Ok(digest);
        }
        let mut w = self.blob_writer(&digest)?;
        w.write_all(bytes)?;
        w.finish()?;
        Ok(digest)
    }

    /// Marks a blob as just used, so a collection that starts while a pull
    /// is still putting its image together does not take it (the collector
    /// keeps unreferenced blobs newer than the oldest job in flight).
    pub fn touch(&self, digest: &str) {
        if let Ok(p) = self.blob_path(digest)
            // Read-only: committed blobs are 0444, and setting the time
            // needs only ownership.
            && let Ok(f) = File::open(p)
        {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
    }

    /// The size of a stored blob, if it is there.
    pub fn blob_size(&self, digest: &str) -> Option<u64> {
        fs::metadata(self.blob_path(digest).ok()?).ok().map(|m| m.len())
    }

    /// Every blob's digest, with its size and modification time.
    pub fn blobs(&self) -> io::Result<Vec<(String, u64, std::time::SystemTime)>> {
        let mut out = Vec::new();
        for e in fs::read_dir(self.root.join("blobs/sha256"))? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let digest = format!("sha256:{name}");
            if digest_hex(&digest).is_err() {
                continue;
            }
            let m = e.metadata()?;
            if m.is_file() {
                out.push((digest, m.len(), m.modified().unwrap_or(std::time::UNIX_EPOCH)));
            }
        }
        Ok(out)
    }

    /// Deletes one blob unless something in this process holds it
    /// ([`Store::pin`]), and what the store keeps about it. Only the daemon's
    /// collector calls this, for blobs no image and no namespace names.
    /// Whether it was deleted.
    pub fn delete_blob(&self, digest: &str) -> bool {
        if !self.remove_unpinned(digest) {
            return false;
        }
        let deleted = [digest.to_owned()];
        self.forget_diff_ids(&deleted);
        crate::compress::forget_gzip_meta(&self.root, &deleted);
        true
    }

    /// Registers what else holds this folder's blobs (see [`Keeper`]):
    /// from then on a removal leaves the blobs it holds.
    pub fn set_keeper(&self, keeper: Keeper) {
        KEEPERS.lock().unwrap_or_else(|e| e.into_inner()).insert(self.root.clone(), keeper);
    }

    /// The blobs of `digests` that the registered [`Keeper`] holds.
    fn kept_elsewhere(&self, digests: &[String]) -> std::collections::HashSet<String> {
        if digests.is_empty() {
            return Default::default();
        }
        let keeper = KEEPERS.lock().unwrap_or_else(|e| e.into_inner()).get(&self.root).cloned();
        keeper.map(|k| k(digests)).unwrap_or_default()
    }

    pub fn blob_path(&self, digest: &str) -> io::Result<PathBuf> {
        Ok(self.root.join("blobs/sha256").join(digest_hex(digest)?))
    }

    /// True if the blob is present, of the expected size and whole. Blobs
    /// are renamed into place only after their digest was checked, but a
    /// file can change after that: a blob whose stat differs from its stamp
    /// is read again and, if its digest is wrong, removed with every image
    /// naming it An unchanged blob costs one stat.
    ///
    /// Without [`Store::use_native_checks`]: present with the expected size,
    /// as before the builder (blobs are renamed into place only after their
    /// digest was checked), nothing read.
    pub fn has_blob(&self, digest: &str, size: u64) -> bool {
        if !self.native_checks() {
            return self.blob_path(digest).is_ok_and(|p| blob_ready(&p, size));
        }
        self.verified(digest, Some(size)).is_ok()
    }

    /// The path of a whole blob, checked as [`Store::has_blob`] checks it,
    /// for a caller that is about to read it; an error that names the blob
    /// when it is missing or was damaged (and is now removed).
    ///
    /// Without [`Store::use_native_checks`]: the blob's path, as
    /// [`Store::blob_path`] gives it, nothing looked at.
    pub fn verified_blob_path(&self, digest: &str) -> io::Result<PathBuf> {
        if !self.native_checks() {
            return self.blob_path(digest);
        }
        self.verified(digest, None)
    }

    /// How many blobs this store has read whole to check them.
    pub fn blobs_hashed(&self) -> u64 {
        self.hashed.load(Ordering::Relaxed)
    }

    fn with_stamps<T>(&self, f: impl FnOnce(&mut crate::stamps::Stamps) -> T) -> T {
        with_stamps(&self.stamps, &self.root, f)
    }

    /// Where the unpacked tar of the compressed layer blob `digest` is kept.
    pub fn layer_tar_path(&self, digest: &str) -> io::Result<PathBuf> {
        Ok(self.root.join(LAYER_TARS).join(digest_hex(digest)?))
    }

    /// What the kept uncompressed tar of layer blob `digest` takes on
    /// disk (0 when none is kept): part of its image's size, as Docker
    /// counts an image's unpacked snapshots, and freed with it.
    pub fn layer_tar_size(&self, digest: &str) -> u64 {
        self.layer_tar_path(digest).ok().and_then(|p| fs::metadata(p).ok()).map_or(0, |m| m.len())
    }

    /// How many layer tars [`Store::layer_tar`] has unpacked.
    pub fn layer_tars_made(&self) -> u64 {
        self.tars_made.load(Ordering::Relaxed)
    }

    /// Overrides the `layer-tars/` cache cap in bytes for this [`Store`]
    /// (`0` evicts all unpinned tars immediately). Useful in tests without
    /// mutating process-wide environment variables.
    pub fn set_layer_tar_cap_bytes(&self, cap_bytes: u64) {
        *self.layer_tar_cap.lock().unwrap_or_else(|e| e.into_inner()) = Some(cap_bytes);
    }

    /// Effective `layer-tars/` cache cap in bytes: the per-store override if
    /// set, else `KIRI_LAYER_TAR_CACHE_MB` (MiB), else
    /// [`DEFAULT_LAYER_TAR_CAP_BYTES`] (1 GiB).
    pub fn layer_tar_cap_bytes(&self) -> u64 {
        if let Some(cap) = *self.layer_tar_cap.lock().unwrap_or_else(|e| e.into_inner()) {
            return cap;
        }
        parse_layer_tar_cap_bytes(std::env::var(LAYER_TAR_CAP_ENV).ok().as_deref())
    }

    /// Total bytes occupied by cached tar files in `layer-tars/`.
    pub fn layer_tars_total_bytes(&self) -> u64 {
        let Ok(entries) = fs::read_dir(self.root.join(LAYER_TARS)) else { return 0 };
        let mut total = 0u64;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "stamps" || hex64_lower(&name).is_none() {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(entry.path())
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
        total
    }

    fn with_tar_stamps<T>(&self, f: impl FnOnce(&mut crate::stamps::Stamps) -> T) -> T {
        with_stamps_at(&self.tar_stamps, &self.root.join(LAYER_TARS).join("stamps"), f)
    }

    fn touch_layer_tar_and_stamp(&self, path: &Path, hex: &str, want: &str, expected: crate::stamps::Stat, already_stamped: bool) {
        if touch_file_mtime(path).is_ok()
            && let Ok(new_stat) = crate::stamps::Stat::of(path)
            && new_stat.ino == expected.ino
            && new_stat.size == expected.size
        {
            self.with_tar_stamps(|s| {
                s.set(
                    hex,
                    crate::stamps::Stamp {
                        stat: new_stat,
                        diff_id: Some(want.to_owned()),
                    },
                )
            });
            return;
        }
        if !already_stamped {
            self.with_tar_stamps(|s| {
                s.set(
                    hex,
                    crate::stamps::Stamp {
                        stat: expected,
                        diff_id: Some(want.to_owned()),
                    },
                )
            });
        }
    }

    /// Evicts the least-recently-used unpinned unpacked tars from `layer-tars/`
    /// until total unpinned bytes are `<= cap_bytes`, returning
    /// `(evicted_count, freed_bytes)`.
    ///
    /// Holds [`BLOB_LOCK`] (respecting the `#1240` lock order: never acquires
    /// `INDEX_LOCK`, and only touches `PINNED` and `tar_stamps` under
    /// [`BLOB_LOCK`]), skips any entry currently held by a [`Pin`], sorts
    /// remaining entries oldest-first by modification time, and removes each
    /// selected tar together with its `tar_stamps` entry.
    pub fn evict_layer_tars(&self, cap_bytes: u64) -> (usize, u64) {
        struct Entry {
            path: PathBuf,
            stamp_key: String,
            lower: String,
            size: u64,
            mtime: std::time::SystemTime,
        }

        let dir = self.root.join(LAYER_TARS);
        let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(rd) = fs::read_dir(&dir) else {
            return (0, 0);
        };
        let mut candidates = Vec::new();
        let mut total_unpinned = 0u64;
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "stamps" {
                continue;
            }
            let Some(lower) = hex64_lower(&name) else {
                continue;
            };
            let path = entry.path();
            let canonical = dir.join(&lower);
            if pinned(&path) || (canonical != path && pinned(&canonical)) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let size = meta.len();
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            total_unpinned = total_unpinned.saturating_add(size);
            candidates.push(Entry {
                path,
                stamp_key: name,
                lower,
                size,
                mtime,
            });
        }
        if total_unpinned <= cap_bytes || candidates.is_empty() {
            return (0, 0);
        }
        candidates.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.lower.cmp(&b.lower)));
        let mut evicted = 0usize;
        let mut freed = 0u64;
        let mut removed_keys = Vec::new();
        for c in candidates {
            if total_unpinned <= cap_bytes {
                break;
            }
            let gone = match fs::remove_file(&c.path) {
                Ok(()) => {
                    evicted += 1;
                    freed = freed.saturating_add(c.size);
                    true
                }
                Err(e) if absent(&e) => true,
                Err(_) => false,
            };
            if gone {
                total_unpinned = total_unpinned.saturating_sub(c.size);
                if c.lower != c.stamp_key {
                    removed_keys.push(c.lower);
                }
                removed_keys.push(c.stamp_key);
            }
        }
        if !removed_keys.is_empty() {
            self.with_tar_stamps(|s| {
                for key in &removed_keys {
                    s.remove(key);
                }
            });
        }
        (evicted, freed)
    }

    /// The uncompressed tar of the compressed layer blob `digest`, which
    /// unpacks to `diff_id`, as a file to read in place, held from deletion
    /// while the pin lives. It is made once by `unpack` (which writes the
    /// blob's uncompressed bytes), checked against `diff_id` as it is
    /// written, and kept beside the blobs as a cache: it never becomes a
    /// blob, so no image ever names it and what is pushed or saved is the
    /// blob as pulled. A kept tar is trusted while its stat is the one
    /// stamped when it was checked (one stat), read whole and checked again
    /// otherwise, and made again if it is not `diff_id`. Hits refresh its
    /// modification time so LRU eviction ([`Store::evict_layer_tars`]) keeps
    /// active base layers warm; it also goes when its blob does (an image
    /// removed, a blob found damaged), and the start-up check removes any
    /// whose blob is gone.
    pub fn layer_tar(&self, digest: &str, diff_id: &str, unpack: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>) -> io::Result<(PathBuf, Pin)> {
        let hex = digest_hex(digest)?.to_owned();
        let want = digest_hex(diff_id)?.to_owned();
        let path = self.layer_tar_path(digest)?;
        let pin = {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            *PINNED.lock().unwrap_or_else(|e| e.into_inner()).entry(path.clone()).or_insert(0) += 1;
            Pin(Some(path.clone()))
        };
        let making = MAKING_TARS.lock().unwrap_or_else(|e| e.into_inner()).entry(path.to_string_lossy().into_owned()).or_default().clone();
        let _making = making.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(stat) = crate::stamps::Stat::of(&path) {
            let stamped = self.with_tar_stamps(|s| s.get(&hex).is_some_and(|st| st.stat == stat && st.diff_id.as_deref() == Some(want.as_str())));
            if stamped {
                self.touch_layer_tar_and_stamp(&path, &hex, &want, stat, true);
                return Ok((path, pin));
            }
            self.hashed.fetch_add(1, Ordering::Relaxed);
            let mut h = Sha256::new();
            io::copy(&mut File::open(&path)?, &mut HashWriter(&mut h))?;
            if hex_of(&h.finalize()) == want && crate::stamps::Stat::of(&path).ok().as_ref() == Some(&stat) {
                self.touch_layer_tar_and_stamp(&path, &hex, &want, stat, false);
                return Ok((path, pin));
            }
            log_error(&format!("the unpacked copy of layer {digest} was not {diff_id}; unpacking it again"));
        }
        fs::create_dir_all(self.root.join(LAYER_TARS))?;
        let tmp = self.root.join("tmp").join(format!("layertar.{hex}.{}.{}", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        let file = File::create(&tmp)?;
        let mut w = TarWriter { f: io::BufWriter::with_capacity(256 << 10, file), h: Sha256::new() };
        let written = unpack(&mut w).and_then(|()| w.f.flush());
        let got = hex_of(&w.h.finalize());
        let file = w.f.into_inner().map_err(|e| e.into_error());
        let done = written.and(file).and_then(|f| {
            if got != want {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("layer {digest} unpacks to sha256:{got}, not {diff_id}")));
            }
            // Synced before it is renamed and stamped: a crash never
            // leaves a stamped tar with lost bytes.
            f.sync_all()
        });
        if let Err(e) = done {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            fs::rename(&tmp, &path)?;
        }
        self.tars_made.fetch_add(1, Ordering::Relaxed);
        // Set mtime via the same monotonic CLOCK_REALTIME floor used on cache
        // hits so newly unpacked tars never inherit a coarser kernel jiffy
        // timestamp older than an earlier hit (e.g. Linux ext4 CONFIG_HZ=250).
        let _ = touch_file_mtime(&path);
        if let Ok(stat) = crate::stamps::Stat::of(&path) {
            self.with_tar_stamps(|s| s.set(&hex, crate::stamps::Stamp { stat, diff_id: Some(want) }));
        }
        // Unpacked from the blob and hashed: what the blob unpacks to.
        self.diff_ids().record(digest, diff_id);
        drop(_making);
        let cap = self.layer_tar_cap_bytes();
        if self.layer_tars_total_bytes() > cap {
            self.evict_layer_tars(cap);
        }
        Ok((path, pin))
    }

    /// Removes the unpacked tar of blob `digest`, if one is kept and
    /// nothing holds it. Callers hold [`BLOB_LOCK`].
    fn remove_layer_tar(&self, digest: &str) {
        let _ = self.remove_layer_tar_sized(digest);
    }

    /// Removes the unpacked tar of blob `digest`, returning its freed size
    /// (0 when absent, pinned, or removal fails). Callers hold [`BLOB_LOCK`].
    fn remove_layer_tar_sized(&self, digest: &str) -> u64 {
        let Ok(path) = self.layer_tar_path(digest) else { return 0 };
        if pinned(&path) {
            return 0;
        }
        let size = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(&path).is_ok() {
            if let Ok(h) = digest_hex(digest) {
                self.with_tar_stamps(|s| s.remove(&h.to_ascii_lowercase()));
            }
            return size;
        }
        0
    }

    fn stamp(&self, hex: &str, path: &Path, diff_id: Option<String>) {
        stamp_blob(&self.stamps, &self.root, hex, path, diff_id);
    }

    fn verified(&self, digest: &str, size: Option<u64>) -> io::Result<PathBuf> {
        let hex = digest_hex(digest)?;
        let path = self.blob_path(digest)?;
        let stat = crate::stamps::Stat::of(&path).map_err(|e| io::Error::new(e.kind(), format!("blob {digest}: {e}")))?;
        if size.is_some_and(|s| s != stat.size) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("blob {digest} is {} bytes, not {}", stat.size, size.unwrap_or(0))));
        }
        if self.with_stamps(|s| s.get(hex).is_some_and(|st| st.stat == stat)) {
            return Ok(path);
        }
        self.hashed.fetch_add(1, Ordering::Relaxed);
        let mut f = File::open(&path)?;
        let mut h = Sha256::new();
        io::copy(&mut f, &mut HashWriter(&mut h))?;
        let got = hex_of(&h.finalize());
        // Stat again: a blob replaced while it was read is judged next time.
        if crate::stamps::Stat::of(&path).ok().as_ref() != Some(&stat) {
            return Ok(path);
        }
        if got == hex {
            self.stamp(hex, &path, None);
            return Ok(path);
        }
        self.remove_damaged(digest, stat.ino, &format!("its content hashes to sha256:{got}"));
        Err(io::Error::new(io::ErrorKind::InvalidData, format!("layer {digest} was damaged in the image store and has been removed; pull or build the image again")))
    }

    /// Removes a blob found damaged, if it is still the file that was
    /// checked, and drops every image naming it.
    fn remove_damaged(&self, digest: &str, ino: u64, why: &str) {
        let Ok(path) = self.blob_path(digest) else { return };
        {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if crate::stamps::Stat::of(&path).is_ok_and(|s| s.ino == ino) {
                let _ = fs::remove_file(&path);
            }
            self.remove_layer_tar(digest);
        }
        if let Ok(h) = digest_hex(digest) {
            self.with_stamps(|s| s.remove(h));
        }
        crate::compress::forget_gzip_meta(&self.root, &[digest.to_owned()]);
        let dropped = self.drop_images_naming(&[digest.to_owned()]).unwrap_or_default();
        log_error(&format!("removed damaged blob {digest} ({why}){}", dropped_text(&dropped)));
    }

    /// Drops every image that names one of `digests` as its config or a layer.
    fn drop_images_naming(&self, digests: &[String]) -> io::Result<Vec<String>> {
        let _lock = self.lock_index()?;
        let mut images = self.read_locked()?;
        let names = |i: &Image| digests.iter().any(|d| &i.config_digest == d || i.layers.iter().any(|l| &l.digest == d));
        let dropped: Vec<String> = images.iter().filter(|i| names(i)).map(|i| i.name.clone()).collect();
        if !dropped.is_empty() {
            images.retain(|i| !names(i));
            self.write_index(&images)?;
        }
        Ok(dropped)
    }

    /// Makes the renames of blobs written so far durable: one fsync of the
    /// blob folder, before a record names them.
    pub fn sync_blobs(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            File::open(self.root.join("blobs/sha256"))?.sync_all()
        }
        #[cfg(not(unix))]
        {
            // Windows rejects opening directories without `FILE_FLAG_BACKUP_SEMANTICS`
            // and rejects `FlushFileBuffers` on directory handles with `ERROR_ACCESS_DENIED`.
            Ok(())
        }
    }

    /// The start-up check. It deletes a file in exactly three cases:
    ///
    /// - in `tmp/` (or a `*.tmp` beside the index): what a write that never
    ///   finished left, its writing process gone ([`leftover`]);
    /// - in `layer-tars/`: an unpacked tar whose blob is surely absent and
    ///   that no build holds;
    /// - in `blobs/sha256/`: a blob whose content no longer hashes to its
    ///   name. Only a blob whose stat differs from the stamp recorded when
    ///   it was last known whole is read to find out; one never stamped
    ///   (written before stamps existed) is left to its first use.
    ///
    /// What an image's record or a manifest says about a blob (its size)
    /// never decides anything: a blob is judged by its own digest. An image
    /// naming a blob that is surely absent, or that was just found damaged,
    /// is dropped from the index (no file of it is deleted then). A blob
    /// that cannot be looked at for any other reason keeps its images.
    /// Costs one listing of `tmp/` and of `layer-tars/` and one stat per
    /// blob an image names, plus a read of each blob changed since its
    /// stamp. Returns what it removed or dropped, also logged.
    pub fn check(&self) -> io::Result<Vec<String>> {
        let mut repairs = Vec::new();
        for (dir, is_tmp) in [(self.root.join("tmp"), true), (self.root.join(INGEST_DIR), true), (self.root.clone(), false)] {
            let Ok(entries) = fs::read_dir(&dir) else { continue };
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if (is_tmp || name.ends_with(".tmp")) && leftover(&name, &e.path()) {
                    let p = e.path();
                    let gone = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
                    if gone.is_ok() {
                        repairs.push(format!("removed {}, left by a write that never finished", p.display()));
                    }
                }
            }
        }
        // An unpacked layer tar whose blob is gone (removed while a build
        // held the tar) goes too.
        if let Ok(entries) = fs::read_dir(self.root.join(LAYER_TARS)) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name == "stamps" || !surely_absent(&self.root.join("blobs/sha256").join(&name)) {
                    continue;
                }
                let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                if !pinned(&e.path()) && fs::remove_file(e.path()).is_ok() {
                    self.with_tar_stamps(|s| s.remove(&name));
                }
            }
        }
        let images = self.images()?;
        let mut missing_configs = std::collections::HashSet::new();
        let mut missing_ununpacked_layers = std::collections::HashSet::new();
        let mut damaged: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for i in &images {
            for d in std::iter::once(i.config_digest.as_str()).chain(i.layers.iter().map(|l| l.digest.as_str())) {
                if !seen.insert(d) {
                    continue;
                }
                let (Ok(hex), Ok(path)) = (digest_hex(d), self.blob_path(d)) else { continue };
                let is_config = images.iter().any(|img| img.config_digest == d);
                let has_ununpacked_layer_ref = images.iter().any(|img| {
                    img.layers
                        .iter()
                        .any(|l| l.digest == d && !l.diff_id.as_deref().is_some_and(crate::diffid::is_lowercase_sha256))
                });
                let stat = match crate::stamps::Stat::of(&path) {
                    Ok(stat) => stat,
                    Err(e) if absent(&e) => {
                        if is_config {
                            missing_configs.insert(d.to_owned());
                        }
                        if has_ununpacked_layer_ref {
                            missing_ununpacked_layers.insert(d.to_owned());
                        }
                        if is_config || has_ununpacked_layer_ref {
                            repairs.push(format!("blob {d} is missing"));
                        }
                        continue;
                    }
                    // Not readable now is not gone: the image is kept, and
                    // a use of the blob reports the error.
                    Err(e) => {
                        repairs.push(format!("blob {d} could not be looked at ({e}); its images are kept"));
                        continue;
                    }
                };
                if is_config && stat.size > MAX_CONFIG {
                    repairs.push(format!("config blob {d} is {} bytes; the limit is {MAX_CONFIG}", stat.size));
                    missing_configs.insert(d.to_owned());
                    continue;
                }
                let stamp = self.with_stamps(|s| s.get(hex).map(|st| st.stat.clone()));
                match stamp {
                    // Unchanged since it was known whole, or never stamped:
                    // nothing read.
                    Some(st) if st == stat => {}
                    None => {}
                    // Changed since: its own digest says whether it is whole.
                    Some(_) => {
                        self.hashed.fetch_add(1, Ordering::Relaxed);
                        let mut h = Sha256::new();
                        let read = File::open(&path).and_then(|mut f| io::copy(&mut f, &mut HashWriter(&mut h)));
                        let got = hex_of(&h.finalize());
                        if read.is_err() || crate::stamps::Stat::of(&path).ok().as_ref() != Some(&stat) {
                            continue;
                        }
                        if got == hex {
                            self.stamp(hex, &path, None);
                            continue;
                        }
                        {
                            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                            if crate::stamps::Stat::of(&path).is_ok_and(|s| s.ino == stat.ino) && fs::remove_file(&path).is_ok() {
                                repairs.push(format!("removed blob {d}: its content hashes to sha256:{got}"));
                            }
                            self.remove_layer_tar(d);
                        }
                        self.with_stamps(|s| s.remove(hex));
                        crate::compress::forget_gzip_meta(&self.root, &[d.to_owned()]);
                        damaged.push(d.to_owned());
                    }
                }
            }
        }
        if !missing_configs.is_empty() || !missing_ununpacked_layers.is_empty() || !damaged.is_empty() {
            let should_drop = |i: &Image| {
                missing_configs.contains(&i.config_digest)
                    || damaged.iter().any(|d| d == &i.config_digest || i.layers.iter().any(|l| &l.digest == d))
                    || i.layers.iter().any(|l| {
                        missing_ununpacked_layers.contains(&l.digest)
                            && !l.diff_id.as_deref().is_some_and(crate::diffid::is_lowercase_sha256)
                    })
            };
            let _lock = self.lock_index()?;
            let mut locked_images = self.read_locked()?;
            let dropped: Vec<String> = locked_images.iter().filter(|i| should_drop(i)).map(|i| i.name.clone()).collect();
            if !dropped.is_empty() {
                locked_images.retain(|i| !should_drop(i));
                self.write_index(&locked_images)?;
            }
            for n in dropped {
                repairs.push(format!("dropped image {n}: a blob it names is missing or damaged; pull or build it again"));
            }
        }
        for r in &repairs {
            log_error(&format!("store check at start: {r}"));
        }
        Ok(repairs)
    }

    pub fn blob_writer(&self, digest: &str) -> io::Result<BlobWriter> {
        let tmp = self.root.join("tmp").join(format!("{}.{}.{}", digest_hex(digest)?, std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        Ok(BlobWriter {
            stamps: self.stamps.clone(),
            root: self.root.clone(),
            file: File::create(&tmp)?,
            hasher: Sha256::new(),
            tmp,
            dest: self.blob_path(digest)?,
            expected: digest.to_owned(),
            written: 0,
        })
    }

    /// A writer for a blob whose digest is not known yet (`docker load`):
    /// it is named after what was written once `finish` is called.
    pub fn ingest(&self) -> io::Result<Ingest> {
        let tmp = self.root.join("tmp").join(format!("ingest.{}.{}", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        Ok(Ingest { stamps: self.stamps.clone(), file: File::create(&tmp)?, hasher: Sha256::new(), tmp, root: self.root.clone(), written: 0 })
    }

    /// Creates an exclusive read/write staging file inside `<root>/ingest/`
    /// (same filesystem as `blobs/sha256/`) so `kiri-forge worker` can write a
    /// layer tar directly via an `SCM_RIGHTS` descriptor and [`Store::finish_ingest_file`]
    /// can publish it by atomic rename with zero extra disk copy.
    pub fn open_ingest_file(&self) -> io::Result<(PathBuf, File)> {
        let dir = self.root.join(INGEST_DIR);
        fs::create_dir_all(&dir)?;
        for _ in 0..32 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
            let tmp = dir.join(format!("ingest.{}.{seq}.{nanos:08x}", std::process::id()));
            let mut opts = File::options();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            match opts.open(&tmp) {
                Ok(file) => return Ok((tmp, file)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "could not create exclusive ingest file"))
    }

    /// Hashes `temp_path` from offset 0, flushes it, pins its destination blob,
    /// and renames it into `blobs/sha256/<hex>` with zero extra disk copy.
    pub fn finish_ingest_file(&self, temp_path: &Path) -> io::Result<(String, u64, Pin)> {
        self.finish_ingest_file_opts(temp_path, None, true)
    }

    /// As [`Store::finish_ingest_file`], optionally reusing `(digest, size)`
    /// already computed while writing `temp_path` by the trusted `kiri-forge`
    /// worker and optionally deferring `sync_all` to [`Store::sync_store_fs`].
    pub fn finish_ingest_file_opts(
        &self,
        temp_path: &Path,
        trusted_hash: Option<(&str, u64)>,
        sync: bool,
    ) -> io::Result<(String, u64, Pin)> {
        let sync = sync || cfg!(feature = "fault-inject");
        let file = if cfg!(windows) && sync {
            File::options().read(true).write(true).open(temp_path)?
        } else {
            File::open(temp_path)?
        };
        let (digest, size) = match trusted_hash {
            Some((d, sz)) if file.metadata()?.len() == sz && digest_hex(d).is_ok() => (d.to_owned(), sz),
            _ => hash_stream(io::BufReader::with_capacity(256 << 10, &file))?,
        };
        let hex = digest_hex(&digest)?.to_owned();
        let dest = self.root.join("blobs/sha256").join(&hex);
        let pin = {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let pin = Pin::take(dest.clone());
            if blob_ready(&dest, size) {
                drop(file);
                let _ = fs::remove_file(temp_path);
                return Ok((digest, size, pin));
            }
            if sync {
                file.sync_all()?;
            }
            drop(file);
            crate::fault::point("blob-tmp");
            fs::rename(temp_path, &dest)?;
            pin
        };
        crate::fault::point("blob-renamed");
        self.stamp(&hex, &dest, None);
        Ok((digest, size, pin))
    }

    /// Removes an unfinished staging file created by [`Store::open_ingest_file`].
    pub fn abort_ingest_file(&self, temp_path: &Path) {
        let _ = fs::remove_file(temp_path);
    }

    /// The image index. One that does not parse is repaired first, see
    /// [`Store::recover`], rather than failing every caller from then on.
    pub fn images(&self) -> io::Result<Vec<Image>> {
        match self.read_index()? {
            Index::Valid(images) => Ok(images),
            Index::Corrupt(..) => {
                let _lock = self.lock_index()?;
                self.read_locked()
            }
        }
    }

    /// Reads the image index under the in-process index lock and passes it to
    /// `f`, so `f` can pin blobs ([`Store::pin`], [`Store::hold_image`])
    /// atomically before a concurrent [`Store::put_image`] or
    /// [`Store::remove_image`] can replace the index and delete them.
    /// `f` must not call methods that re-acquire the index lock.
    pub fn with_images<T>(&self, f: impl FnOnce(&[Image]) -> T) -> io::Result<T> {
        let guard = INDEX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let images = match self.read_index()? {
            Index::Valid(images) => images,
            Index::Corrupt(..) => {
                drop(guard);
                let _lock = self.lock_index()?;
                let images = self.read_locked()?;
                return Ok(f(&images));
            }
        };
        Ok(f(&images))
    }

    fn read_index(&self) -> io::Result<Index> {
        match fs::read(self.root.join("images.json")) {
            Ok(bytes) => Ok(match serde_json::from_slice(&bytes) {
                Ok(images) => Index::Valid(images),
                Err(e) => Index::Corrupt(bytes, e),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Index::Valid(Vec::new())),
            Err(e) => Err(e),
        }
    }

    /// Takes the index lock. Everything that rewrites the index holds it from
    /// reading the index to renaming the new one into place.
    fn lock_index(&self) -> io::Result<IndexLock> {
        let guard = INDEX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("images.lock"))?;
        let file = match file.lock() {
            Ok(()) => Some(file),
            // A filesystem without file locks still has the process-wide one.
            Err(e) if e.kind() == io::ErrorKind::Unsupported => None,
            Err(e) => return Err(e),
        };
        Ok(IndexLock {
            _file: file,
            _guard: guard,
        })
    }

    /// The index, read with the lock held, repairing it if it is damaged.
    fn read_locked(&self) -> io::Result<Vec<Image>> {
        match self.read_index()? {
            Index::Valid(images) => Ok(images),
            Index::Corrupt(bytes, error) => Ok(self.recover(&bytes, &error)),
        }
    }

    /// Moves a damaged index aside as `images.json.corrupt-<seconds>-<n>`,
    /// writes back the images that can still be read from it and logs at
    /// error level. Never fails: with the index unwritable the caller still
    /// gets what could be read, and its own write reports the problem.
    ///
    /// Blobs are untouched, so an image lost with the index is pulled again
    /// from the cached layers. The registry's manifests, and so the names and
    /// layer lists, are not kept on the host: only the index itself can say
    /// which image a blob belongs to.
    fn recover(&self, bytes: &[u8], error: &serde_json::Error) -> Vec<Image> {
        let moved = crate::jsonfile::move_aside(&self.root.join("images.json"));
        let images = salvage(bytes);
        let written = if images.is_empty() {
            Ok(())
        } else {
            self.write_index(&images)
        };
        let kept = match &moved {
            Ok(aside) => format!("moved to {}", aside.display()),
            Err(e) => format!("not moved aside: {e}"),
        };
        let wrote = match &written {
            Ok(()) => String::new(),
            Err(e) => format!("; the repaired index was not written: {e}"),
        };
        let lost = missing(bytes, &images);
        let lost = if lost.is_empty() {
            String::new()
        } else {
            format!("; dropped from the list: {} (their layers are kept while the copy is)", lost.join(", "))
        };
        log_error(&format!(
            "image index unreadable ({error}): {kept}, {} image(s) recovered{lost}{wrote}",
            images.len()
        ));
        images
    }

    /// The `images.json.corrupt-*` copies kept beside the index, and the
    /// images they name that it no longer lists; `None` with no copy. While
    /// a copy is kept, the layers of the images it may still hold are not
    /// someone else's to delete: the daemon keeps every unpacked layer and
    /// says so in `docker info`. Removing the copies ends it.
    pub fn index_damage(&self) -> io::Result<Option<IndexDamage>> {
        // Read first: a damaged index is moved aside by this very read.
        let images = self.images()?;
        let copies = crate::jsonfile::kept_copies(&self.root.join("images.json"))?;
        if copies.is_empty() {
            return Ok(None);
        }
        let mut names = Vec::new();
        for c in &copies {
            for n in missing(&fs::read(c).unwrap_or_default(), &images) {
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
        Ok(Some(IndexDamage { copies, missing: names }))
    }

    pub fn find(&self, name: &str) -> io::Result<Option<Image>> {
        let r = Reference::parse(name).ok();
        Ok(self.images()?.into_iter().find(|i| i.name == name || i.digest == name || r.as_ref().is_some_and(|r| i.matches(r))))
    }

    /// As [`Store::find`], holding every blob the found image references
    /// ([`Store::hold_image`]) before releasing the index lock so a concurrent
    /// tag replacement or removal cannot delete them in between.
    pub fn find_pinned(&self, name: &str) -> io::Result<Option<(Image, Vec<Pin>)>> {
        let r = Reference::parse(name).ok();
        self.with_images(|images| {
            let found = images
                .iter()
                .find(|i| i.name == name || i.digest == name || r.as_ref().is_some_and(|r| i.matches(r)))
                .cloned()?;
            let pins = self.hold_image(&found);
            Some((found, pins))
        })
    }

    /// Adds `image`, replacing any image with the same name. The blobs only
    /// the replaced image used go, as [`Store::remove_image`] deletes them:
    /// nothing would name them any more (#864).
    pub fn put_image(&self, image: Image) -> io::Result<()> {
        let _lock = self.lock_index()?;
        let (replaced, mut images): (Vec<Image>, Vec<Image>) = self.read_locked()?.into_iter().partition(|i| i.name == image.name);
        images.push(image);
        self.write_index(&images)?;
        for old in &replaced {
            self.remove_unused_blobs(old, &images);
        }
        Ok(())
    }

    /// Records the manifest a push of `name` left in its registry, so
    /// RepoDigests names what the registry has, as Docker's does: deploy tools
    /// pin to it. Every tag of the image in that repository gets it, as there.
    /// Not if `name` became another image during the push.
    pub fn set_pushed(&self, name: &str, config_digest: &str, digest: &str) -> io::Result<()> {
        let _lock = self.lock_index()?;
        let mut images = self.read_locked()?;
        let Some(repo) = images.iter().find(|i| i.name == name && i.config_digest == config_digest).map(|i| i.repo().to_owned()) else { return Ok(()) };
        for i in images.iter_mut().filter(|i| i.config_digest == config_digest && i.repo() == repo) {
            i.digest = digest.to_owned();
            i.index_digest = None;
        }
        self.write_index(&images)
    }

    /// Keeps the blob `digest` from deletion while the pin lives. Pin first,
    /// then check the blob is there: taking the blob lock serialises the pin
    /// with [`Store::remove_unpinned`] so a deletion already past its check
    /// finishes before this returns.
    pub fn pin(&self, digest: &str) -> Pin {
        match self.blob_path(digest) {
            Ok(p) => {
                let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                Pin::take(p)
            }
            Err(_) => Pin(None),
        }
    }

    /// Keeps the blob `digest` from deletion if it is already on disk with
    /// `size` bytes. The presence check and the hold both run under the blob
    /// lock so a concurrent [`Store::put_image`] or [`Store::remove_image`]
    /// cannot delete the blob in between.
    pub fn pin_existing(&self, digest: &str, size: u64) -> Option<Pin> {
        let path = self.blob_path(digest).ok()?;
        let pin = {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            blob_ready(&path, size).then(|| Pin::take(path))?
        };
        if self.native_checks() && self.verified(digest, Some(size)).is_err() {
            return None;
        }
        Some(pin)
    }

    /// Keeps every blob `image` references (config, raw manifest, multi-arch
    /// index, and layers) from deletion until the returned pins are dropped.
    pub fn hold_image(&self, image: &Image) -> Vec<Pin> {
        let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        image.referenced_digests().filter_map(|d| self.blob_path(d).ok()).map(Pin::take).collect()
    }

    /// Removes the image and deletes blobs no remaining image uses and
    /// nothing holds ([`Store::pin`], a containerd namespace: [`Keeper`]).
    pub fn remove_image(&self, name: &str) -> io::Result<Option<Image>> {
        let _lock = self.lock_index()?;
        let mut images = self.read_locked()?;
        let Some(pos) = images.iter().position(|i| i.name == name) else { return Ok(None) };
        let removed = images.remove(pos);
        self.write_index(&images)?;
        self.remove_unused_blobs(&removed, &images);
        Ok(Some(removed))
    }

    /// Deletes the blobs of `gone` that no image in `images` uses and
    /// nothing holds ([`Store::pin`]). Called with the index lock held,
    /// once `images` is written.
    fn remove_unused_blobs(&self, gone: &Image, images: &[Image]) {
        let in_use = |d: &str| images.iter().any(|i| i.referenced_digests().any(|r| r == d));
        let unused: Vec<String> = gone.referenced_digests().filter(|d| !in_use(d)).map(str::to_owned).collect();
        let held = self.kept_elsewhere(&unused);
        let mut deleted = Vec::new();
        for d in unused.into_iter().filter(|d| !held.contains(d)) {
            if self.remove_unpinned(&d) {
                deleted.push(d);
            }
        }
        self.forget_diff_ids(&deleted);
        crate::compress::forget_gzip_meta(&self.root, &deleted);
    }

    /// Deletes the blob `digest` if no image uses it and nothing holds it,
    /// as [`Store::remove_image`] deletes the blobs it frees: for a writer
    /// that put a blob in that nothing came to name.
    pub fn remove_if_unused(&self, digest: &str) -> io::Result<()> {
        let _lock = self.lock_index()?;
        let images = self.read_locked()?;
        if !images.iter().any(|i| i.referenced_digests().any(|r| r == digest)) && self.kept_elsewhere(&[digest.to_owned()]).is_empty() && self.remove_unpinned(digest) {
            let deleted = [digest.to_owned()];
            self.forget_diff_ids(&deleted);
            crate::compress::forget_gzip_meta(&self.root, &deleted);
        }
        Ok(())
    }

    /// Fast pre-check (without modifying a damaged index or spawning external
    /// workers) for whether `blobs/sha256/`, `layer-tars/`, `tmp/`, or
    /// `ingest/` holds any candidate orphan outside `images.json` and
    /// `keep_digests`.
    pub fn has_prune_candidates(&self, keep_digests: &[String]) -> io::Result<bool> {
        let Index::Valid(images) = self.read_index()? else {
            return Ok(false);
        };
        if !matches!(crate::jsonfile::kept_copies(&self.root.join("images.json")), Ok(c) if c.is_empty()) {
            return Ok(false);
        }
        let keep = build_keep_hexes(&images, keep_digests);
        if let Ok(entries) = fs::read_dir(self.root.join("blobs/sha256")) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(lower) = hex64_lower(&name)
                    && !keep.contains(&lower)
                {
                    return Ok(true);
                }
            }
        }
        if let Ok(entries) = fs::read_dir(self.root.join(LAYER_TARS)) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "stamps" {
                    continue;
                }
                if let Some(lower) = hex64_lower(&name)
                    && !keep.contains(&lower)
                    && surely_absent(&self.root.join("blobs/sha256").join(&lower))
                {
                    return Ok(true);
                }
            }
        }
        for dir in [self.root.join("tmp"), self.root.join(INGEST_DIR)] {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if leftover(&name, &entry.path()) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Deletes unreferenced blobs in `blobs/sha256/` (along with their layer
    /// tars, diff_ids, gzip metadata, and stamps), orphaned layer tars, and
    /// stale leftover temp files from exited writers. Returns
    /// `(deleted_blobs_count, bytes_reclaimed)`.
    ///
    /// Preserves all digests referenced by `images.json`, `keep_digests`, and
    /// active [`Pin`]s, and aborts safely (`Ok((0, 0))`) when `images.json` is
    /// damaged.
    pub fn prune_unreferenced_blobs(&self, keep_digests: &[String]) -> io::Result<(usize, u64)> {
        self.prune_unreferenced_blobs_with(keep_digests, &|_| false)
    }

    /// As [`Store::prune_unreferenced_blobs`], also checking `still_needed(digest)`
    /// under [`BLOB_LOCK`] before deleting any blob or orphaned layer tar so
    /// concurrent container creates or step-cache handoffs cannot race.
    pub fn prune_unreferenced_blobs_with(
        &self,
        keep_digests: &[String],
        still_needed: &(dyn Fn(&str) -> bool + Sync),
    ) -> io::Result<(usize, u64)> {
        let _lock = self.lock_index()?;
        let images = self.read_locked()?;
        // Check corrupt backup copies directly while holding `_lock`: calling
        // `self.index_damage()` here would re-enter `lock_index()` on corrupt data.
        if !matches!(crate::jsonfile::kept_copies(&self.root.join("images.json")), Ok(c) if c.is_empty()) {
            return Ok((0, 0));
        }
        let keep = build_keep_hexes(&images, keep_digests);
        let mut deleted = Vec::new();
        let mut deleted_hexes = Vec::new();
        let mut reclaimed = 0u64;
        if let Ok(entries) = fs::read_dir(self.root.join("blobs/sha256")) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let Some(lower) = hex64_lower(&name) else { continue };
                if keep.contains(&lower) {
                    continue;
                }
                let digest = format!("sha256:{lower}");
                if let Some(bytes) = self.remove_unpinned_entry_sized(&entry.path(), &digest, still_needed) {
                    reclaimed = reclaimed.saturating_add(bytes);
                    deleted.push(digest);
                    deleted_hexes.push(lower);
                }
            }
        }
        if let Ok(entries) = fs::read_dir(self.root.join(LAYER_TARS)) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "stamps" {
                    continue;
                }
                let Some(lower) = hex64_lower(&name) else { continue };
                if keep.contains(&lower) || !surely_absent(&self.root.join("blobs/sha256").join(&lower)) {
                    continue;
                }
                let digest = format!("sha256:{lower}");
                let Some(canonical_tar) = self.layer_tar_path(&digest).ok() else { continue };
                let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let path = entry.path();
                if surely_absent(&self.root.join("blobs/sha256").join(&lower))
                    && !pinned(&path)
                    && (canonical_tar == path || !pinned(&canonical_tar))
                    && !still_needed(&digest)
                {
                    let size = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
                    if fs::remove_file(&path).is_ok() {
                        self.with_tar_stamps(|s| s.remove(&name));
                        reclaimed = reclaimed.saturating_add(size);
                    }
                }
            }
        }
        for dir in [self.root.join("tmp"), self.root.join(INGEST_DIR)] {
            let Ok(entries) = fs::read_dir(dir) else { continue };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let path = entry.path();
                if leftover(&name, &path) {
                    let size = entry_bytes(&path);
                    let gone = if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                        fs::remove_dir_all(&path)
                    } else {
                        fs::remove_file(&path)
                    };
                    if gone.is_ok() {
                        reclaimed = reclaimed.saturating_add(size);
                    }
                }
            }
        }
        if !deleted.is_empty() {
            self.forget_diff_ids(&deleted);
            crate::compress::forget_gzip_meta(&self.root, &deleted);
            self.with_stamps(|s| {
                for h in &deleted_hexes {
                    s.remove(h);
                }
            });
        }
        Ok((deleted.len(), reclaimed))
    }

    /// The hold check and the delete under the blob lock, which a writer's
    /// pin and rename take too ([`Ingest::finish_pinned`]): a blob written
    /// or found again by a writer between the two is never deleted.
    fn remove_unpinned(&self, digest: &str) -> bool {
        self.blob_path(digest)
            .ok()
            .and_then(|p| self.remove_unpinned_entry_sized(&p, digest, &|_| false))
            .is_some()
    }

    fn remove_unpinned_entry_sized(
        &self,
        path: &Path,
        digest: &str,
        still_needed: &(dyn Fn(&str) -> bool + Sync),
    ) -> Option<u64> {
        let canonical = self.blob_path(digest).ok()?;
        let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if pinned(path) || (canonical != path && pinned(&canonical)) || still_needed(digest) {
            return None;
        }
        let size = fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(path).is_ok() {
            let tar_size = self.remove_layer_tar_sized(digest);
            return Some(size.saturating_add(tar_size));
        }
        let _ = self.remove_layer_tar_sized(digest);
        None
    }

    /// Returns the persisted 32-hex guest store ID from `<root>/guest-store-id`,
    /// or `None` if absent or malformed.
    pub fn guest_store_id(&self) -> io::Result<Option<String>> {
        Ok(self.read_guest_store_id_raw()?.0)
    }

    fn read_guest_store_id_raw(&self) -> io::Result<(Option<String>, bool)> {
        match fs::read_to_string(self.root.join(GUEST_STORE_ID_FILE)) {
            Ok(raw) => match normalize_store_id(raw.trim()) {
                Ok(id) => Ok((Some(id), false)),
                Err(_) => Ok((None, true)),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((None, false)),
            Err(e) => Err(e),
        }
    }

    /// Records verified `(digest, diff_id, unpacked_bytes)` updates onto every
    /// matching layer in `images.json` under `INDEX_LOCK`.
    pub fn mark_layers_unpacked(&self, updates: &[(String, String, u64)]) -> io::Result<()> {
        self.mark_layers_unpacked_matching(updates).map(|_| ())
    }

    /// As [`Store::mark_layers_unpacked`], returning the normalized `sha256:...`
    /// layer digests that matched an image layer in `images.json`.
    pub fn mark_layers_unpacked_matching(&self, updates: &[(String, String, u64)]) -> io::Result<std::collections::HashSet<String>> {
        let mut matched = std::collections::HashSet::new();
        let mut by_digest: std::collections::HashMap<String, (String, u64)> = std::collections::HashMap::new();
        for (digest, diff_id, unpacked_bytes) in updates {
            let Ok(hex) = digest_hex(digest) else { continue };
            if !crate::diffid::is_lowercase_sha256(diff_id) {
                continue;
            }
            let norm = format!("sha256:{}", hex.to_ascii_lowercase());
            by_digest.insert(norm, (diff_id.clone(), *unpacked_bytes));
        }
        if by_digest.is_empty() {
            return Ok(matched);
        }
        let _lock = self.lock_index()?;
        let mut images = self.read_locked()?;
        let mut changed = false;
        for img in &mut images {
            for l in &mut img.layers {
                let Ok(hex) = digest_hex(&l.digest) else { continue };
                let key = format!("sha256:{}", hex.to_ascii_lowercase());
                if let Some((diff_id, bytes)) = by_digest.get(&key) {
                    if l.diff_id.as_deref() != Some(diff_id.as_str()) {
                        l.diff_id = Some(diff_id.clone());
                        changed = true;
                    }
                    if (*bytes > 0 && l.unpacked_bytes != Some(*bytes)) || l.unpacked_bytes.is_none() {
                        l.unpacked_bytes = Some(*bytes);
                        changed = true;
                    }
                    matched.insert(key);
                }
            }
        }
        if changed {
            self.write_index(&images)?;
        }
        Ok(matched)
    }

    /// Evicts a layer's host compressed blob (`blobs/sha256/<hex>`) and any
    /// cached `layer-tars/<hex>` under `BLOB_LOCK` once durably unpacked in the
    /// guest. Never evicts a blob currently pinned in `PINNED`. Returns bytes
    /// removed from host disk.
    pub fn evict_unpacked_blob(&self, digest: &str) -> u64 {
        let Ok(hex) = digest_hex(digest) else { return 0 };
        let Ok(path) = self.blob_path(digest) else { return 0 };
        let freed = {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if pinned(&path) {
                return 0;
            }
            let blob_bytes = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
            let removed_blob = if fs::remove_file(&path).is_ok() {
                blob_bytes
            } else {
                0
            };
            let removed_tar = self.remove_layer_tar_sized(digest);
            removed_blob.saturating_add(removed_tar)
        };
        if freed > 0 {
            self.with_stamps(|s| s.remove(&hex.to_ascii_lowercase()));
            crate::compress::forget_gzip_meta(&self.root, &[digest.to_owned()]);
        }
        freed
    }

    /// Reconciles `images.json` against the guest's `store_id` and committed
    /// `.done` `LayerInventory` entries `(hex, diff_id, unpacked_bytes)`.
    /// Returns the IDs (`config_digest`) of images removed because an evicted
    /// layer was absent from the guest store.
    pub fn reconcile_guest_layers(&self, guest_store_id: &str, inventory: &[(String, String, u64)]) -> io::Result<Vec<String>> {
        let report = self.reconcile_guest_layers_report(guest_store_id, inventory)?;
        let mut ids = Vec::new();
        for img in report.removed {
            if !ids.contains(&img.config_digest) {
                ids.push(img.config_digest);
            }
        }
        Ok(ids)
    }

    /// Detailed variant of [`Store::reconcile_guest_layers`] returning both
    /// `store_id_changed` status and the full removed `Image` records.
    pub fn reconcile_guest_layers_report(&self, guest_store_id: &str, inventory: &[(String, String, u64)]) -> io::Result<ReconcileReport> {
        let norm_id = normalize_store_id(guest_store_id)?;
        let mut inv_map: std::collections::HashMap<String, (String, u64)> = std::collections::HashMap::with_capacity(inventory.len());
        for (hex, diff_id, bytes) in inventory {
            let h = hex.strip_prefix("sha256:").unwrap_or(hex.as_str()).to_ascii_lowercase();
            if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                inv_map.insert(h, (diff_id.to_ascii_lowercase(), *bytes));
            }
        }

        let _lock = self.lock_index()?;
        let (previous_store_id, had_corrupt_id) = self.read_guest_store_id_raw()?;
        let store_id_changed = had_corrupt_id || previous_store_id.as_deref().is_some_and(|p| p != norm_id);
        let images = self.read_locked()?;
        let mut kept = Vec::with_capacity(images.len());
        let mut removed = Vec::new();
        let mut modified = false;

        for mut img in images {
            let config_missing = self.blob_path(&img.config_digest).is_ok_and(|p| surely_absent(&p));
            if config_missing {
                removed.push(img);
                modified = true;
                continue;
            }
            let mut config_diff_ids: Option<Vec<String>> = None;
            let mut keep_image = true;
            for (idx, l) in img.layers.iter_mut().enumerate() {
                let Ok(hex) = digest_hex(&l.digest) else {
                    keep_image = false;
                    break;
                };
                let hex_lower = hex.to_ascii_lowercase();
                let host_absent = self.blob_path(&l.digest).is_ok_and(|p| surely_absent(&p));
                let inv_entry = inv_map.get(&hex_lower);

                match inv_entry {
                    Some((inv_diff, inv_bytes)) => {
                        let conflict = inv_diff.is_empty() || l.diff_id.as_deref().is_some_and(|d| d != inv_diff);
                        if conflict {
                            if host_absent {
                                keep_image = false;
                                break;
                            }
                            if clear_unpacked_state(l) {
                                modified = true;
                            }
                        } else if l.diff_id.is_some() {
                            if (*inv_bytes > 0 && l.unpacked_bytes != Some(*inv_bytes)) || l.unpacked_bytes.is_none() {
                                l.unpacked_bytes = Some(*inv_bytes);
                                modified = true;
                            }
                        } else if host_absent {
                            if !inv_diff.is_empty() {
                                let ids = match &config_diff_ids {
                                    Some(ids) => ids,
                                    None => {
                                        let parsed = self
                                            .read_config(&img.config_digest)
                                            .ok()
                                            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                                            .and_then(|v| {
                                                crate::diffid::parse_config_diff_ids(&v)
                                                    .ok()
                                                    .map(|ids| ids.into_iter().map(str::to_owned).collect::<Vec<_>>())
                                            })
                                            .unwrap_or_default();
                                        config_diff_ids = Some(parsed);
                                        config_diff_ids.as_ref().expect("set above")
                                    }
                                };
                                if ids.get(idx).map(String::as_str) == Some(inv_diff.as_str()) {
                                    l.diff_id = Some(inv_diff.clone());
                                    l.unpacked_bytes = Some(*inv_bytes);
                                    modified = true;
                                } else {
                                    keep_image = false;
                                    break;
                                }
                            } else {
                                keep_image = false;
                                break;
                            }
                        }
                    }
                    None => {
                        if host_absent {
                            keep_image = false;
                            break;
                        }
                        if clear_unpacked_state(l) {
                            modified = true;
                        }
                    }
                }
            }
            if keep_image {
                kept.push(img);
            } else {
                removed.push(img);
                modified = true;
            }
        }

        if modified {
            self.write_index(&kept)?;
            for old in &removed {
                self.remove_unused_blobs(old, &kept);
            }
        }
        if previous_store_id.as_deref() != Some(&norm_id) || had_corrupt_id {
            crate::jsonfile::replace_at(&self.root.join(GUEST_STORE_ID_FILE), norm_id.as_bytes(), crate::jsonfile::Durable::Now, "")?;
        }
        Ok(ReconcileReport { previous_store_id, store_id_changed, removed })
    }

    /// Replaces the index with `images`, see [`crate::jsonfile::replace`].
    /// Callers hold the index lock.
    fn write_index(&self, images: &[Image]) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(images).map_err(io::Error::other)?;
        crate::jsonfile::replace_at(&self.root.join("images.json"), &bytes, crate::jsonfile::Durable::Now, "index")
    }
}

fn clear_unpacked_state(layer: &mut Layer) -> bool {
    layer.diff_id.take().is_some() | layer.unpacked_bytes.take().is_some()
}

fn normalize_store_id(id: &str) -> io::Result<String> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid guest store_id {id:?}")));
    }
    Ok(id.to_ascii_lowercase())
}

/// Writes a blob to a temporary file, hashing as it goes, and only moves it
/// into the store if the digest matches.
#[derive(Debug)]
pub struct BlobWriter {
    stamps: SharedStamps,
    root: PathBuf,
    file: File,
    hasher: Sha256,
    tmp: PathBuf,
    dest: PathBuf,
    expected: String,
    written: u64,
}

impl Write for BlobWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl BlobWriter {
    /// Verifies the digest and publishes the blob. Returns bytes written.
    pub fn finish(self) -> io::Result<u64> {
        let written = self.written;
        self.finish_pinned()?;
        Ok(written)
    }

    /// As [`BlobWriter::finish`], holding the blob ([`Store::pin`]) from before
    /// it is in place: a concurrent removal or tag replacement cannot delete it
    /// between the rename and the caller recording an image that names it.
    pub fn finish_pinned(mut self) -> io::Result<Pin> {
        let actual = format!("sha256:{}", hex(&std::mem::take(&mut self.hasher).finalize()));
        if actual != self.expected {
            let _ = fs::remove_file(&self.tmp);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("digest mismatch: expected {}, got {actual}", self.expected),
            ));
        }
        self.file.sync_all()?;
        crate::fault::point("blob-tmp");
        let pin = {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let pin = Pin::take(self.dest.clone());
            if blob_ready(&self.dest, self.written) {
                let _ = fs::remove_file(&self.tmp);
                return Ok(pin);
            }
            fs::rename(&self.tmp, &self.dest)?;
            pin
        };
        crate::fault::point("blob-renamed");
        // Hashed as it was written: its stamp says so, and nothing reads it
        // again to check until it changes.
        if let Some(h) = self.expected.strip_prefix("sha256:") {
            stamp_blob(&self.stamps, &self.root, h, &self.dest, None);
        }
        Ok(pin)
    }
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        // A writer dropped without finish() leaves no partial blob behind.
        // After a successful finish() the tmp path no longer exists.
        let _ = fs::remove_file(&self.tmp);
    }
}

/// See [`Store::ingest`].
#[derive(Debug)]
pub struct Ingest {
    stamps: SharedStamps,
    file: File,
    hasher: Sha256,
    tmp: PathBuf,
    root: PathBuf,
    written: u64,
}

impl Write for Ingest {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn blob_ready(dest: &Path, expected_size: u64) -> bool {
    fs::symlink_metadata(dest).is_ok_and(|m| m.is_file() && m.len() == expected_size)
}

impl Ingest {
    /// Publishes the blob under its digest. Returns (digest, size).
    pub fn finish(mut self) -> io::Result<(String, u64)> {
        let hex = hex(&std::mem::take(&mut self.hasher).finalize());
        let dest = self.root.join("blobs/sha256").join(&hex);
        if blob_ready(&dest, self.written) {
            let _ = fs::remove_file(&self.tmp);
            return Ok((format!("sha256:{hex}"), self.written));
        }
        self.file.sync_all()?;
        crate::fault::point("blob-tmp");
        {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            fs::rename(&self.tmp, &dest)?;
        }
        crate::fault::point("blob-renamed");
        stamp_blob(&self.stamps, &self.root, &hex, &dest, None);
        Ok((format!("sha256:{hex}"), self.written))
    }

    /// As [`Ingest::finish`], the blob held ([`Store::pin`]) from before
    /// it is in place: a removal of the last image using a blob of the same
    /// digest cannot delete it between the rename and the writer recording
    /// an image that names it (`docker load`).
    pub fn finish_pinned(self) -> io::Result<(String, u64, Pin)> {
        self.finish_pinned_opts(true)
    }

    pub fn finish_pinned_nosync(self) -> io::Result<(String, u64, Pin)> {
        self.finish_pinned_opts(false)
    }

    fn finish_pinned_opts(mut self, sync: bool) -> io::Result<(String, u64, Pin)> {
        let hex = hex(&std::mem::take(&mut self.hasher).finalize());
        let dest = self.root.join("blobs/sha256").join(&hex);
        let sync = sync || cfg!(feature = "fault-inject");
        let pin = {
            let _one = BLOB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let pin = Pin::take(dest.clone());
            if blob_ready(&dest, self.written) {
                let _ = fs::remove_file(&self.tmp);
                return Ok((format!("sha256:{hex}"), self.written, pin));
            }
            if sync {
                self.file.sync_all()?;
            }
            crate::fault::point("blob-tmp");
            fs::rename(&self.tmp, &dest)?;
            pin
        };
        crate::fault::point("blob-renamed");
        stamp_blob(&self.stamps, &self.root, &hex, &dest, None);
        Ok((format!("sha256:{hex}"), self.written, pin))
    }
}

impl Drop for Ingest {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.tmp);
    }
}

/// Hashes every byte of `r` with SHA-256, returning `(digest, bytes_read)`.
pub fn hash_stream(mut r: impl io::Read) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("sha256:{}", hex(&hasher.finalize())), total))
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

pub(crate) fn hex_of(bytes: &[u8]) -> String {
    hex(bytes)
}

/// `; dropped images: a, b` for a log line, or nothing.
fn dropped_text(names: &[String]) -> String {
    if names.is_empty() { String::new() } else { format!("; dropped the images naming it: {}", names.join(", ")) }
}

fn hex64_lower(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    (lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit())).then_some(lower)
}

fn parse_layer_tar_cap_bytes(raw: Option<&str>) -> u64 {
    raw.map(str::trim)
        .and_then(|s| s.parse::<u64>().ok())
        .map(|mb| mb.saturating_mul(1 << 20))
        .unwrap_or(DEFAULT_LAYER_TAR_CAP_BYTES)
}

static LAST_TAR_MTIME_NS: AtomicU64 = AtomicU64::new(0);

fn next_layer_tar_mtime() -> std::time::SystemTime {
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    // Advance by at least 1 us so consecutive creations and hits within one
    // clock/filesystem tick stay strictly ordered across ext4, APFS, and NTFS.
    const MIN_STEP_NS: u64 = 1_000;
    let mut prev = LAST_TAR_MTIME_NS.load(Ordering::Relaxed);
    loop {
        let next = now_ns.max(prev.saturating_add(MIN_STEP_NS));
        match LAST_TAR_MTIME_NS.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return std::time::UNIX_EPOCH + std::time::Duration::from_nanos(next),
            Err(cur) => prev = cur,
        }
    }
}

fn touch_file_mtime(path: &Path) -> io::Result<()> {
    let mtime = next_layer_tar_mtime();
    match File::options().write(true).open(path) {
        Ok(f) => f.set_modified(mtime),
        Err(_) => File::open(path)?.set_modified(mtime),
    }
}

fn build_keep_hexes(images: &[Image], keep_digests: &[String]) -> std::collections::HashSet<String> {
    let mut keep: std::collections::HashSet<String> = images
        .iter()
        .flat_map(|i| i.referenced_digests())
        .filter_map(|d| digest_hex(d).ok())
        .map(str::to_ascii_lowercase)
        .collect();
    for d in keep_digests {
        if let Ok(hex) = digest_hex(d) {
            keep.insert(hex.to_ascii_lowercase());
        }
    }
    keep
}

fn entry_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else { return 0 };
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total = 0u64;
    let mut todo = vec![path.to_path_buf()];
    while let Some(dir) = todo.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => todo.push(p),
                Ok(m) => total = total.saturating_add(m.len()),
                Err(_) => {}
            }
        }
    }
    total
}

/// Whether a file in `tmp/` (or a `*.tmp` beside the index) is what a write
/// that never finished left: its name carries the writing process's id
/// (`<hex>.<pid>.<n>`, `ingest.<pid>.<n>`, `images.json.<pid>.<n>.tmp`,
/// `scan-<pid>-<hex>`), and that process is gone. A name that carries no id
/// is gone enough when a day old.
fn leftover(name: &str, path: &Path) -> bool {
    let pid = name.split(['.', '-']).find_map(|p| p.parse::<u32>().ok().filter(|n| *n > 1 && p.len() < 11));
    let old = || fs::metadata(path).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a.as_secs() > 86_400);
    match pid {
        Some(p) if p == std::process::id() => false,
        Some(p) => !crate::proc::alive(p),
        None => old(),
    }
}

/// Whether an error says the file is not there: a definite "no such file",
/// or a component of its path that is not a folder (so nothing can be
/// there). Permission, I/O and other errors say nothing about it.
fn absent(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
}

/// True only when the file at `path` is known not to exist.
fn surely_absent(path: &Path) -> bool {
    fs::metadata(path).err().is_some_and(|e| absent(&e))
}

/// Writes a layer tar to its file, hashing it as it goes.
struct TarWriter {
    f: io::BufWriter<File>,
    h: Sha256,
}

impl Write for TarWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.f.write(buf)?;
        self.h.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

struct HashWriter<'a>(&'a mut Sha256);

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blob something still uses (a save, a push, a load not yet
    /// recorded) outlives the removal of the image that named it.
    #[test]
    fn a_pinned_blob_outlives_the_removal_of_its_image() {
        let root = std::env::temp_dir().join(format!("kiri-store-pin-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let mut ingest = store.ingest().unwrap();
        ingest.write_all(b"a layer a save is sending").unwrap();
        let (layer, size) = ingest.finish().unwrap();
        let image = |name: &str| Image { mirror: None,
            name: name.into(),
            digest: "sha256:manifest".into(),
            index_digest: None,
            config_digest: format!("sha256:{}", "3".repeat(64)),
            layers: vec![Layer::new(layer.clone(), size, "application/vnd.oci.image.layer.v1.tar".into())],
            size,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
        };
        store.put_image(image("a:1")).unwrap();
        let pin = store.pin(&layer);
        store.remove_image("a:1").unwrap();
        assert!(store.has_blob(&layer, size), "something still holds it");
        drop(pin);
        store.put_image(image("b:1")).unwrap();
        store.remove_image("b:1").unwrap();
        assert!(!store.has_blob(&layer, size), "no one holds it any more");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_paths_instead_of_digests() {
        let root = std::env::temp_dir().join(format!("kiri-store-path-test-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        let outside = root.with_extension("outside");
        fs::write(&outside, b"do not touch").unwrap();
        let path = outside.to_string_lossy().into_owned();
        assert!(store.blob_path(&path).is_err());
        assert!(store.blob_path("sha256:../outside").is_err());
        assert!(!store.has_blob(&path, 12));
        assert!(store.blob_writer(&path).is_err());
        assert!(store.read_config(&path).is_err());

        let image = Image { mirror: None,
            name: "malicious:latest".into(),
            digest: "sha256:manifest".into(),
            index_digest: None,
            config_digest: path.clone(),
            layers: vec![Layer::new(path, 12, "application/vnd.oci.image.layer.v1.tar".into())],
            size: 12,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
        };
        store.put_image(image).unwrap();
        store.remove_image("malicious:latest").unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"do not touch");
        fs::remove_dir_all(&root).unwrap();
        fs::remove_file(&outside).unwrap();
    }

    #[test]
    fn finds_a_pull_by_index_digest_by_either_digest() {
        let root = std::env::temp_dir().join(format!("kiri-store-index-test-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        let (index, manifest) = (format!("sha256:{}", "1".repeat(64)), format!("sha256:{}", "2".repeat(64)));
        let image = Image { mirror: None,
            name: format!("kindest/node@{index}"),
            digest: manifest.clone(),
            index_digest: Some(index.clone()),
            config_digest: format!("sha256:{}", "3".repeat(64)),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
        };
        assert_eq!(image.repo(), "kindest/node");
        assert_eq!(image.repo_digest(), Some(format!("kindest/node@{index}")));
        store.put_image(image).unwrap();
        for name in [format!("kindest/node@{index}"), format!("kindest/node:v1.37.0@{index}"), format!("kindest/node@{manifest}"), manifest.clone()] {
            assert!(store.find(&name).unwrap().is_some(), "{name}");
        }
        assert!(store.find(&format!("other/node@{index}")).unwrap().is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn removes_raw_manifest_and_index_blobs_when_no_image_references_them() {
        let root = std::env::temp_dir().join(format!("kiri-store-raw-manifest-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let put = |bytes: &[u8]| {
            let mut w = store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let (cfg, cfg_sz) = put(b"{\"os\":\"linux\",\"architecture\":\"amd64\"}");
        let (man, man_sz) = put(b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\"}");
        let (idx, idx_sz) = put(b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\"}");
        let img = |name: &str| Image {
            name: name.into(),
            digest: man.clone(),
            index_digest: Some(idx.clone()),
            config_digest: cfg.clone(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
            mirror: None,
        };
        store.put_image(img("app:1")).unwrap();
        store.put_image(img("app:latest")).unwrap();
        store.remove_image("app:1").unwrap();
        assert!(store.has_blob(&cfg, cfg_sz) && store.has_blob(&man, man_sz) && store.has_blob(&idx, idx_sz), "second tag still holds all blobs");
        store.remove_image("app:latest").unwrap();
        assert!(!store.has_blob(&cfg, cfg_sz) && !store.has_blob(&man, man_sz) && !store.has_blob(&idx, idx_sz), "last tag frees raw manifest and index blobs");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_push_leaves_the_registry_manifest_in_repo_digests() {
        let root = std::env::temp_dir().join(format!("kiri-store-push-test-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        let d = |c: &str| format!("sha256:{}", c.repeat(64));
        let image = |name: &str, config: &str, index: Option<String>| Image { mirror: None,
            name: name.into(),
            digest: d(config),
            index_digest: index,
            config_digest: d(config),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
        };
        // Built here: no registry has it yet, so no RepoDigest, as with Docker.
        store.put_image(image("localhost:5000/built:1", "1", None)).unwrap();
        // The same image's other tags: one in its repository, one in another registry.
        store.put_image(image("localhost:5000/built:latest", "1", None)).unwrap();
        store.put_image(image("localhost:5001/built:1", "1", None)).unwrap();
        // Pulled: alpine's index. Tagged in its repository it keeps that; in
        // another it has none there, rather than a digest that one lacks.
        let pulled = Image { digest: d("8"), ..image("alpine:latest", "2", Some(d("9"))) };
        assert_eq!(pulled.tagged("alpine:old".into()).repo_digest(), Some(format!("alpine@{}", d("9"))));
        store.put_image(pulled.tagged("localhost:5000/tagged:1".into())).unwrap();
        store.put_image(image("localhost:5000/other:1", "3", None)).unwrap();
        let repo_digest = |n: &str| store.find(n).unwrap().unwrap().repo_digest();
        for n in ["localhost:5000/built:1", "localhost:5000/tagged:1", "localhost:5000/other:1"] {
            assert_eq!(repo_digest(n), None, "{n}");
        }
        store.set_pushed("localhost:5000/built:1", &d("1"), &d("a")).unwrap();
        store.set_pushed("localhost:5000/tagged:1", &d("2"), &d("b")).unwrap();
        // The name now another image: that one keeps its own.
        store.set_pushed("localhost:5000/other:1", &d("4"), &d("c")).unwrap();
        assert_eq!(repo_digest("localhost:5000/built:1"), Some(format!("localhost:5000/built@{}", d("a"))));
        // Pushing one tag gives the repository's other tags of it the digest; elsewhere it has none.
        assert_eq!(repo_digest("localhost:5000/built:latest"), Some(format!("localhost:5000/built@{}", d("a"))));
        assert_eq!(repo_digest("localhost:5001/built:1"), None);
        assert_eq!(repo_digest("localhost:5000/tagged:1"), Some(format!("localhost:5000/tagged@{}", d("b"))));
        assert_eq!(repo_digest("localhost:5000/other:1"), None);
        // And a pull by the pushed digest finds the image here.
        assert!(store.find(&format!("localhost:5000/built@{}", d("a"))).unwrap().is_some());
        fs::remove_dir_all(&root).unwrap();
    }

    fn scratch(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("kiri-store-{tag}-test-{}", std::process::id()))
    }

    fn named(name: &str) -> Image {
        Image {
            name: name.into(),
            digest: format!("sha256:{}", "1".repeat(64)),
            index_digest: None,
            config_digest: format!("sha256:{}", "2".repeat(64)),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
            mirror: None,
        }
    }

    fn names(store: &Store) -> Vec<String> {
        let mut n: Vec<String> = store
            .images()
            .unwrap()
            .into_iter()
            .map(|i| i.name)
            .collect();
        n.sort();
        n
    }

    fn corrupt_files(root: &Path) -> Vec<PathBuf> {
        fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("images.json.corrupt-")
            })
            .collect()
    }

    #[test]
    fn a_shorter_rewrite_over_a_longer_index_is_recovered() {
        let root = scratch("interleaved");
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let all: Vec<String> = (0..8).map(|i| format!("app{i}:latest")).collect();
        for n in &all {
            store.put_image(named(n)).unwrap();
        }
        // What two interleaved writers left: a shorter document written over
        // the longer one in place, without truncating, so the old tail is still there.
        let path = root.join("images.json");
        let long = fs::read(&path).unwrap();
        let shorter = serde_json::to_vec_pretty(&store.images().unwrap()[..7]).unwrap();
        let mut torn = long.clone();
        torn[..shorter.len()].copy_from_slice(&shorter);
        assert!(torn.len() > shorter.len() && serde_json::from_slice::<Vec<Image>>(&torn).is_err());
        fs::write(&path, &torn).unwrap();

        // The index reads again, with what its first document held, and the damaged file is kept.
        assert_eq!(names(&store), all[..7]);
        let aside = corrupt_files(&root);
        assert_eq!(aside.len(), 1);
        assert_eq!(fs::read(&aside[0]).unwrap(), torn);
        assert!(serde_json::from_slice::<Vec<Image>>(&fs::read(&path).unwrap()).is_ok());
        // And it takes new images as before.
        store.put_image(named("after:1")).unwrap();
        assert_eq!(names(&store).len(), 8);
        assert_eq!(corrupt_files(&root).len(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_truncated_index_keeps_its_complete_records() {
        let root = scratch("truncated");
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        for n in ["a:1", "b:1", "c:1"] {
            store.put_image(named(n)).unwrap();
        }
        let path = root.join("images.json");
        let bytes = fs::read(&path).unwrap();
        assert_eq!(store.index_damage().unwrap(), None, "no copy, no damage");
        fs::write(&path, &bytes[..bytes.len() - 40]).unwrap();
        // The image cut off is named while the copy is kept (#440), the
        // first time the index is read too, and is no longer missing once it
        // is back in the list.
        let damage = store.index_damage().unwrap().unwrap();
        assert_eq!(names(&store), ["a:1", "b:1"]);
        assert_eq!(corrupt_files(&root).len(), 1);
        assert_eq!((damage.copies, damage.missing), (corrupt_files(&root), vec!["c:1".to_owned()]));
        store.put_image(named("c:1")).unwrap();
        assert!(store.index_damage().unwrap().unwrap().missing.is_empty());
        for c in corrupt_files(&root) {
            fs::remove_file(c).unwrap();
        }
        assert_eq!(store.index_damage().unwrap(), None, "removing the copy ends it");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn record_names_are_the_records_own() {
        let bytes = serde_json::to_vec_pretty(&vec![named("a:1"), named("b:1"), named("c:1")]).unwrap();
        assert_eq!(record_names(&bytes), ["a:1", "b:1", "c:1"]);
        // A field inside a record that is called name too is not a record.
        assert_eq!(record_names(br#"[{"name": "a:1", "config": {"name": "no"}, "x": [1, {"y": 2}]}, {"name":"b:1"}]"#), ["a:1", "b:1"]);
        let compact = serde_json::to_vec(&vec![named("a:1"), named("b:1")]).unwrap();
        assert_eq!(record_names(&compact), ["a:1", "b:1"]);
        // Cut inside the last record, after its name: still named.
        let at = bytes.windows(9).rposition(|w| w == b"\"digest\":").unwrap();
        assert_eq!(missing(&bytes[..at], &[named("a:1")]), ["b:1", "c:1"]);
        // Cut inside the name itself: no half name.
        let at = bytes.windows(5).rposition(|w| w == b"c:1\",").unwrap() + 1;
        assert_eq!(record_names(&bytes[..at]), ["a:1", "b:1"]);
    }

    #[test]
    fn an_unreadable_index_starts_over_without_failing_requests() {
        let root = scratch("garbage");
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        fs::write(root.join("images.json"), b"not json at all").unwrap();
        assert!(store.images().unwrap().is_empty());
        assert!(store.find("alpine:3.20").unwrap().is_none());
        assert_eq!(corrupt_files(&root).len(), 1);
        store.put_image(named("alpine:3.20")).unwrap();
        assert_eq!(names(&store), ["alpine:3.20"]);
        // A change that finds the damage first repairs it too.
        fs::write(root.join("images.json"), b"[{").unwrap();
        store.put_image(named("b:1")).unwrap();
        assert_eq!(names(&store), ["b:1"]);
        assert_eq!(corrupt_files(&root).len(), 2);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_writes_all_land_and_leave_no_trailing_bytes() {
        let root = scratch("concurrent");
        let _ = fs::remove_dir_all(&root);
        Store::open(&root).unwrap();
        // Each writer has its own Store, as the daemon and the CLI do.
        let writers: Vec<_> = (0..16)
            .map(|t| {
                let root = root.clone();
                std::thread::spawn(move || {
                    let store = Store::open(&root).unwrap();
                    for i in 0..10_u32 {
                        store.put_image(named(&format!("t{t}/img:{i}"))).unwrap();
                        if i % 3 == 0 {
                            store
                                .remove_image(&format!("t{t}/img:{}", i.saturating_sub(1)))
                                .unwrap();
                        }
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let bytes = fs::read(root.join("images.json")).unwrap();
        let images: Vec<Image> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(bytes, serde_json::to_vec_pretty(&images).unwrap());
        // Per writer: 10 added; at i = 0, 3, 6, 9 one is removed (img:0, 2, 5, 8).
        assert_eq!(images.len(), 16 * (10 - 4));
        assert!(corrupt_files(&root).is_empty());
        let stray: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(stray.is_empty(), "{stray:?}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn repo_strips_a_tag_but_not_a_port() {
        let named = |name: &str| Image { mirror: None,
            name: name.into(),
            digest: String::new(),
            index_digest: None,
            config_digest: String::new(),
            layers: Vec::new(),
            size: 0,
            platform: String::new(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
        };
        assert_eq!(named("alpine:latest").repo(), "alpine");
        assert_eq!(named("localhost:5000/app:1").repo(), "localhost:5000/app");
        assert_eq!(named("localhost:5000/app").repo(), "localhost:5000/app");
        assert_eq!(named(&format!("kindest/node@sha256:{}", "a".repeat(64))).repo(), "kindest/node");
    }

    #[test]
    fn ingest_skips_rewrite_only_when_existing_blob_matches_size() {
        let root = scratch("ingest-skip");
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let data = b"hello content addressed store";
        let mut w = store.ingest().unwrap();
        w.write_all(data).unwrap();
        let (digest, size) = w.finish().unwrap();
        let path = store.blob_path(&digest).unwrap();
        assert_eq!(size, data.len() as u64);

        // Existing matching file: finish_pinned keeps it without replacing it.
        let mut w2 = store.ingest().unwrap();
        w2.write_all(data).unwrap();
        let (d2, s2, _pin) = w2.finish_pinned().unwrap();
        assert_eq!((d2, s2), (digest.clone(), size));
        assert_eq!(fs::read(&path).unwrap(), data);

        // Truncated/corrupted blob of wrong size on disk is repaired by rename.
        fs::write(&path, b"short").unwrap();
        let mut w3 = store.ingest().unwrap();
        w3.write_all(data).unwrap();
        w3.finish().unwrap();
        assert_eq!(fs::read(&path).unwrap(), data);

        fs::remove_dir_all(&root).unwrap();
    }

    /// An image put under a name another image had (a commit, build, pull,
    /// load or tag onto it) takes that image's place, and the blobs only the
    /// old one used go as `remove_image` would delete them. Before, they
    /// stayed with no image naming them and nothing could remove them (#864).
    #[test]
    fn an_image_put_under_a_taken_name_frees_the_blobs_only_the_old_one_used() {
        let root = scratch("replace");
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let put = |bytes: &[u8]| {
            let mut w = store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let layer = |(digest, size): &(String, u64)| Layer::new(digest.clone(), *size, "application/vnd.oci.image.layer.v1.tar".into());
        let (shared, old_layer, new_layer) = (put(b"base layer"), put(b"layer of the first build"), put(b"layer of the second build"));
        let (old_cfg, new_cfg) = (put(b"{\"created\":\"first\"}"), put(b"{\"created\":\"second\"}"));
        let (old_man, old_idx) = (put(b"{\"schemaVersion\":2,\"first\":true}"), put(b"{\"schemaVersion\":2,\"manifests\":[]}"));
        let pinned_layer = put(b"layer a save or pull is still using");
        let img = |name: &str, cfg: &(String, u64), manifest: Option<&(String, u64)>, index: Option<&(String, u64)>, layers: &[&(String, u64)]| Image {
            name: name.into(),
            digest: manifest.map_or_else(|| cfg.0.clone(), |m| m.0.clone()),
            index_digest: index.map(|i| i.0.clone()),
            config_digest: cfg.0.clone(),
            layers: layers.iter().map(|l| layer(l)).collect(),
            size: 0,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
            mirror: None,
        };
        let has = |(digest, size): &(String, u64)| store.has_blob(digest, *size);

        // The old image under a second name keeps all its blobs.
        store.put_image(img("app:latest", &old_cfg, Some(&old_man), Some(&old_idx), &[&shared, &old_layer])).unwrap();
        store.put_image(img("app:v1", &old_cfg, Some(&old_man), Some(&old_idx), &[&shared, &old_layer])).unwrap();
        store.put_image(img("app:latest", &new_cfg, None, None, &[&shared, &new_layer])).unwrap();
        assert!(has(&old_cfg) && has(&old_man) && has(&old_idx) && has(&old_layer), "app:v1 still names the old image");

        // Its last name taken: its own config, manifest, index and layer go;
        // the shared layer and the new image's blobs stay.
        store.put_image(img("app:v1", &new_cfg, None, None, &[&shared, &new_layer])).unwrap();
        assert!(!has(&old_cfg) && !has(&old_man) && !has(&old_idx) && !has(&old_layer), "nothing names the old image's blobs any more");
        assert!(has(&shared) && has(&new_cfg) && has(&new_layer), "the new image uses these");

        // Putting the exact same image again under its own name deletes nothing.
        store.put_image(img("app:v1", &new_cfg, None, None, &[&shared, &new_layer])).unwrap();
        assert!(has(&shared) && has(&new_cfg) && has(&new_layer));

        // A blob something still holds outlives the replacement.
        let held_cfg = put(b"{\"created\":\"held\"}");
        store.put_image(img("held:1", &held_cfg, None, None, &[&pinned_layer])).unwrap();
        let pin = store.pin(&pinned_layer.0);
        store.put_image(img("held:1", &new_cfg, None, None, &[&new_layer])).unwrap();
        assert!(has(&pinned_layer), "a pin still holds it");
        assert!(!has(&held_cfg), "unpinned old config went");
        drop(pin);
        assert_eq!(store.images().unwrap().iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["app:latest", "app:v1", "held:1"]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// `pin_existing`, `BlobWriter::finish_pinned`, and `find_pinned` hold
    /// blobs atomically across concurrent `put_image` tag overwrites so no
    /// in-flight pull, build mirror, or container create sees ENOENT.
    #[test]
    fn concurrent_pin_existing_and_finish_pinned_survive_put_image_overwrites() {
        let root = scratch("concurrent-pins");
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();

        let shared_bytes = b"shared base layer bytes".to_vec();
        let shared_digest = sha256_digest(&shared_bytes);
        let shared_size = shared_bytes.len() as u64;
        let cfg1_bytes = br#"{"architecture":"amd64","os":"linux","config":{"Cmd":["v1"]}}"#.to_vec();
        let cfg1_digest = sha256_digest(&cfg1_bytes);
        let cfg1_size = cfg1_bytes.len() as u64;
        let cfg2_bytes = br#"{"architecture":"amd64","os":"linux","config":{"Cmd":["v2"]}}"#.to_vec();
        let cfg2_digest = sha256_digest(&cfg2_bytes);
        let layer2_bytes = b"version two unique layer".to_vec();
        let layer2_digest = sha256_digest(&layer2_bytes);
        let layer2_size = layer2_bytes.len() as u64;

        let write_pinned = |digest: &str, bytes: &[u8]| -> Pin {
            let mut w = store.blob_writer(digest).unwrap();
            w.write_all(bytes).unwrap();
            w.finish_pinned().unwrap()
        };

        // 1. Deterministic checks: pin_existing misses when absent or wrong size,
        // hits when matching, and protects against put_image overwrite;
        // BlobWriter::finish_pinned rejects mismatched digests and pins on success.
        assert!(store.pin_existing(&shared_digest, shared_size).is_none());
        let mut bad = store.blob_writer(&shared_digest).unwrap();
        bad.write_all(b"wrong bytes").unwrap();
        assert!(bad.finish_pinned().is_err());
        assert!(store.pin_existing(&shared_digest, shared_size).is_none());

        let p_shared = write_pinned(&shared_digest, &shared_bytes);
        let p_cfg1 = write_pinned(&cfg1_digest, &cfg1_bytes);
        assert!(store.pin_existing(&shared_digest, shared_size + 1).is_none(), "wrong size is not a hit");
        let existing_pin = store.pin_existing(&shared_digest, shared_size).expect("blob present");

        let make_img = |name: &str, cfg_digest: &str, layer_digest: &str, layer_size: u64| Image {
            name: name.into(),
            digest: cfg_digest.into(),
            index_digest: None,
            config_digest: cfg_digest.into(),
            layers: vec![Layer::new(layer_digest.into(), layer_size, "application/vnd.oci.image.layer.v1.tar".into())],
            size: layer_size,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
            mirror: None,
        };

        let img1 = make_img("race:latest", &cfg1_digest, &shared_digest, shared_size);
        let img2 = make_img("race:latest", &cfg2_digest, &layer2_digest, layer2_size);
        store.put_image(img1.clone()).unwrap();
        drop((p_shared, p_cfg1));

        // Overwrite race:latest with img2 while existing_pin holds shared_digest.
        let p_cfg2 = write_pinned(&cfg2_digest, &cfg2_bytes);
        let p_l2 = write_pinned(&layer2_digest, &layer2_bytes);
        store.put_image(img2.clone()).unwrap();
        drop((p_cfg2, p_l2));
        assert!(store.has_blob(&shared_digest, shared_size), "pin_existing protects blob across put_image");
        assert!(!store.has_blob(&cfg1_digest, cfg1_size), "unpinned cfg1 was freed");
        drop(existing_pin);

        // 2. Multi-threaded stress: overwrite race:latest back and forth between
        // img1 and img2 while concurrent readers use pin_existing,
        // BlobWriter::finish_pinned, and find_pinned.
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            // Writer thread: repeatedly swaps race:latest between img1 and img2.
            s.spawn(|| {
                for round in 0..150 {
                    if round % 2 == 0 {
                        let p1 = write_pinned(&cfg1_digest, &cfg1_bytes);
                        let p2 = write_pinned(&shared_digest, &shared_bytes);
                        store.put_image(img1.clone()).unwrap();
                        drop((p1, p2));
                    } else {
                        let p1 = write_pinned(&cfg2_digest, &cfg2_bytes);
                        let p2 = write_pinned(&layer2_digest, &layer2_bytes);
                        store.put_image(img2.clone()).unwrap();
                        drop((p1, p2));
                    }
                }
                done.store(true, Ordering::Release);
            });

            // Pull-like thread: alternates pin_existing and BlobWriter::finish_pinned
            // on shared_digest and verifies the bytes remain readable while pinned.
            s.spawn(|| {
                let mut hits = 0usize;
                let mut writes = 0usize;
                while !done.load(Ordering::Acquire) {
                    if let Some(pin) = store.pin_existing(&shared_digest, shared_size) {
                        let got = fs::read(store.blob_path(&shared_digest).unwrap()).expect("blob vanished while pin_existing held");
                        assert_eq!(got, shared_bytes);
                        drop(pin);
                        hits += 1;
                    } else {
                        let pin = write_pinned(&shared_digest, &shared_bytes);
                        let got = fs::read(store.blob_path(&shared_digest).unwrap()).expect("blob vanished while finish_pinned held");
                        assert_eq!(got, shared_bytes);
                        drop(pin);
                        writes += 1;
                    }
                }
                assert!(hits + writes > 0);
            });

            // Reader thread (create/mirror-like): atomically looks up and pins
            // race:latest via find_pinned and reads both its config and layer.
            s.spawn(|| {
                let mut reads = 0usize;
                while !done.load(Ordering::Acquire) {
                    if let Some((img, pins)) = store.find_pinned("race:latest").unwrap() {
                        let cfg = store.read_config(&img.config_digest).expect("config vanished while find_pinned held");
                        let layer = fs::read(store.blob_path(&img.layers[0].digest).unwrap()).expect("layer vanished while find_pinned held");
                        if img.config_digest == cfg1_digest {
                            assert_eq!(cfg, cfg1_bytes);
                            assert_eq!(layer, shared_bytes);
                        } else {
                            assert_eq!(cfg, cfg2_bytes);
                            assert_eq!(layer, layer2_bytes);
                        }
                        drop(pins);
                        reads += 1;
                    }
                }
                assert!(reads > 0);
            });
        });

        fs::remove_dir_all(&root).unwrap();
    }
}

/// What a write cut short, a damaged blob or two writers at
/// once leave in the store, and what the store does about it.
#[cfg(test)]
mod integ_tests {
    use super::*;

    fn fresh(tag: &str) -> (PathBuf, Store) {
        let root = std::env::temp_dir().join(format!("kiri-integ-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        (root, store)
    }

    fn put_blob(store: &Store, bytes: &[u8]) -> (String, u64) {
        let mut w = store.ingest().unwrap();
        w.write_all(bytes).unwrap();
        w.finish().unwrap()
    }

    fn image(store: &Store, name: &str, layers: &[(String, u64)]) -> Image {
        let (config, _) = put_blob(store, b"{\"rootfs\":{}}");
        Image {
            name: name.into(),
            digest: format!("sha256:{}", "1".repeat(64)),
            index_digest: None,
            config_digest: config,
            layers: layers.iter().map(|(d, s)| Layer::new(d.clone(), *s, "application/vnd.oci.image.layer.v1.tar".into())).collect(),
            size: 0,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: RunConfig::default(),
            mirror: None,
        }
    }

    fn names(store: &Store) -> Vec<String> {
        let mut n: Vec<String> = store.images().unwrap().into_iter().map(|i| i.name).collect();
        n.sort();
        n
    }

    fn flip(path: &Path) {
        let mut b = fs::read(path).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 0x40;
        fs::write(path, b).unwrap();
    }

    #[test]
    fn start_up_removes_what_a_write_cut_short_left() {
        let (root, store) = fresh("leftovers");
        let dead = 999_999_999u32;
        let left = [
            root.join("tmp").join(format!("ingest.{dead}.3")),
            root.join("tmp").join(format!("{}.{dead}.0", "a".repeat(64))),
            root.join(format!("images.json.{dead}.7.tmp")),
        ];
        for p in &left {
            fs::write(p, b"half").unwrap();
        }
        // An ingest of this process, still being written, is not a leftover.
        let mut live = store.ingest().unwrap();
        live.write_all(b"in flight").unwrap();
        let repairs = store.check().unwrap();
        for p in &left {
            assert!(!p.exists(), "{} is removed", p.display());
            assert!(repairs.iter().any(|r| r.contains(&p.file_name().unwrap().to_string_lossy().into_owned())), "{repairs:?} names {}", p.display());
        }
        live.write_all(b" still").unwrap();
        live.finish().unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn start_up_drops_an_image_whose_blob_is_missing_or_short() {
        let (root, store) = fresh("short");
        let a = put_blob(&store, &vec![7u8; 4096]);
        let b = put_blob(&store, &vec![8u8; 4096]);
        store.put_image(image(&store, "good:1", std::slice::from_ref(&a))).unwrap();
        store.put_image(image(&store, "short:1", &[a.clone(), b.clone()])).unwrap();
        store.put_image(image(&store, "gone:1", &[(format!("sha256:{}", "c".repeat(64)), 10)])).unwrap();
        let p = store.blob_path(&b.0).unwrap();
        let bytes = fs::read(&p).unwrap();
        fs::write(&p, &bytes[..100]).unwrap();
        let repairs = store.check().unwrap();
        assert_eq!(names(&store), ["good:1"]);
        assert!(!p.exists(), "the short blob is removed");
        assert!(store.has_blob(&a.0, a.1), "a whole blob is kept");
        for n in ["short:1", "gone:1", &b.0] {
            assert!(repairs.iter().any(|r| r.contains(n)), "{repairs:?} names {n}");
        }
        assert!(store.check().unwrap().is_empty(), "a second check finds nothing");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A blob is judged by its own digest, never by the size an image's
    /// record gives it: an image recorded with a wrong size for a whole,
    /// shared blob (a manifest that lied, pulled by an older engine) costs
    /// neither the blob nor the other images naming it.
    #[test]
    fn start_up_judges_a_blob_by_its_digest_not_by_a_records_size() {
        let (root, store) = fresh("record-size");
        let a = put_blob(&store, &vec![9u8; 8192]);
        store.put_image(image(&store, "good:1", std::slice::from_ref(&a))).unwrap();
        store.put_image(image(&store, "liar:1", &[(a.0.clone(), a.1 + 5)])).unwrap();
        let repairs = store.check().unwrap();
        assert!(repairs.is_empty(), "{repairs:?}");
        assert_eq!(names(&store), ["good:1", "liar:1"]);
        assert_eq!(fs::read(store.blob_path(&a.0).unwrap()).unwrap(), vec![9u8; 8192], "the blob is untouched");
        // Without a stamp (written by an engine before stamps) the same.
        fs::remove_file(root.join("blobs/stamps")).unwrap();
        let again = Store::open(&root).unwrap();
        assert!(again.check().unwrap().is_empty());
        assert!(again.blob_path(&a.0).unwrap().exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// The start-up check reads a blob only when its stat differs from its
    /// stamp; a whole one is stamped again and kept, one never stamped is
    /// not read at all (its first use judges it).
    #[test]
    fn start_up_reads_only_blobs_changed_since_their_stamp() {
        let (root, store) = fresh("changed-only");
        let blobs: Vec<(String, u64)> = (0..3u8).map(|i| put_blob(&store, &vec![i; 20_000])).collect();
        store.put_image(image(&store, "three:1", &blobs)).unwrap();
        let again = Store::open(&root).unwrap();
        assert!(again.check().unwrap().is_empty());
        assert_eq!(again.blobs_hashed(), 0, "nothing changed: nothing read");
        let p = again.blob_path(&blobs[1].0).unwrap();
        fs::write(&p, fs::read(&p).unwrap()).unwrap();
        let again = Store::open(&root).unwrap();
        assert!(again.check().unwrap().is_empty(), "rewritten whole: kept");
        assert_eq!(again.blobs_hashed(), 1);
        let again = Store::open(&root).unwrap();
        assert!(again.check().unwrap().is_empty());
        assert_eq!(again.blobs_hashed(), 0, "stamped again");
        // Unstamped and damaged: left to its first use.
        fs::remove_file(root.join("blobs/stamps")).unwrap();
        flip(&p);
        let again = Store::open(&root).unwrap();
        assert!(again.check().unwrap().is_empty());
        assert_eq!(again.blobs_hashed(), 0);
        assert!(p.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// A diff_id is recorded only on a blob stamped whole and unchanged,
    /// and is forgotten once the blob changes.
    #[test]
    fn a_diff_id_is_kept_only_with_a_stamp_that_still_matches() {
        let (root, store) = fresh("diffids");
        let a = put_blob(&store, b"layer bytes");
        let d = format!("sha256:{}", "d".repeat(64));
        let ids = store.diff_ids();
        assert_eq!(ids.get(&a.0), None);
        ids.record(&a.0, &d);
        assert_eq!(ids.get(&a.0).as_deref(), Some(d.as_str()));
        assert_eq!(Store::open(&root).unwrap().diff_ids().get(&a.0).as_deref(), Some(d.as_str()), "kept across starts");
        let p = store.blob_path(&a.0).unwrap();
        fs::write(&p, b"layer bytes").unwrap();
        assert_eq!(ids.get(&a.0), None, "the blob changed");
        ids.record(&a.0, &d);
        assert_eq!(ids.get(&a.0), None, "no stamp is made by a record");
        fs::remove_dir_all(&root).unwrap();
    }

    /// With the builder switched off the store does what it did before the
    /// builder: presence and size, nothing read, nothing removed.
    #[test]
    fn without_native_checks_a_blob_is_present_by_its_size() {
        let (root, store) = fresh("off");
        let a = put_blob(&store, &vec![1u8; 100_000]);
        store.put_image(image(&store, "kept:1", std::slice::from_ref(&a))).unwrap();
        flip(&store.blob_path(&a.0).unwrap());
        assert!(store.has_blob(&a.0, a.1));
        assert!(!store.has_blob(&a.0, a.1 + 1));
        assert_eq!(store.verified_blob_path(&a.0).unwrap(), store.blob_path(&a.0).unwrap());
        assert_eq!(store.blobs_hashed(), 0);
        assert_eq!(names(&store), ["kept:1"]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// Flipped bytes are found on use; at start-up too, the blob's stat
    /// having moved since its stamp.
    #[test]
    fn a_blob_with_flipped_bytes_is_found_on_use_and_removed() {
        let (root, store) = fresh("flip");
        store.use_native_checks();
        let a = put_blob(&store, &vec![1u8; 100_000]);
        let b = put_blob(&store, &vec![2u8; 100_000]);
        store.put_image(image(&store, "hurt:1", &[a.clone(), b.clone()])).unwrap();
        store.put_image(image(&store, "fine:1", std::slice::from_ref(&b))).unwrap();
        flip(&store.blob_path(&a.0).unwrap());
        // Its stat moved since its stamp, so the start check reads it.
        let repairs = store.check().unwrap();
        assert!(repairs.iter().any(|r| r.contains(&a.0) && r.contains("hashes to")), "{repairs:?}");
        assert!(!store.has_blob(&a.0, a.1), "a damaged blob is never present");
        assert!(!store.blob_path(&a.0).unwrap().exists(), "and is removed");
        assert_eq!(names(&store), ["fine:1"], "images naming it are dropped");
        assert!(store.has_blob(&b.0, b.1));
        // Written again whole, it is a blob again.
        put_blob(&store, &vec![1u8; 100_000]);
        assert!(store.has_blob(&a.0, a.1));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_verified_blob_is_not_read_again_until_it_changes() {
        let (root, store) = fresh("stamps");
        store.use_native_checks();
        let a = put_blob(&store, &vec![3u8; 50_000]);
        for _ in 0..3 {
            assert!(store.has_blob(&a.0, a.1));
        }
        assert_eq!(store.blobs_hashed(), 0, "written here: its stamp says it was verified");
        // A new process trusts the stamp too.
        let again = Store::open(&root).unwrap();
        again.use_native_checks();
        assert!(again.has_blob(&a.0, a.1));
        assert_eq!(again.blobs_hashed(), 0);
        // Rewritten with the same bytes: ctime moved, so it is read again, once.
        let p = again.blob_path(&a.0).unwrap();
        fs::write(&p, fs::read(&p).unwrap()).unwrap();
        assert!(again.has_blob(&a.0, a.1));
        assert!(again.has_blob(&a.0, a.1));
        assert_eq!(again.blobs_hashed(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_damaged_stamp_file_only_costs_a_hash() {
        let (root, store) = fresh("stamp-damage");
        store.use_native_checks();
        let a = put_blob(&store, &vec![4u8; 50_000]);
        let stamps = root.join("blobs/stamps");
        let mut text = fs::read(&stamps).unwrap();
        let mid = text.len() / 2;
        text[mid] ^= 1;
        text.extend_from_slice(b"garbage line\nsha256 half");
        fs::write(&stamps, text).unwrap();
        let again = Store::open(&root).unwrap();
        again.use_native_checks();
        assert!(again.has_blob(&a.0, a.1));
        assert_eq!(again.blobs_hashed(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A blob whose stat fails for any reason but "not there" keeps its
    /// image and its unpacked tar: a link that loops is one such error
    /// that stops root too.
    #[cfg(unix)]
    #[test]
    fn start_up_keeps_an_image_whose_blob_cannot_be_looked_at() {
        let (root, store) = fresh("statloop");
        let a = put_blob(&store, &vec![5u8; 4096]);
        store.put_image(image(&store, "kept:1", std::slice::from_ref(&a))).unwrap();
        let p = store.blob_path(&a.0).unwrap();
        let tar = store.layer_tar_path(&a.0).unwrap();
        fs::create_dir_all(tar.parent().unwrap()).unwrap();
        fs::write(&tar, b"unpacked").unwrap();
        fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(&p, &p).unwrap();
        let repairs = store.check().unwrap();
        assert_eq!(names(&store), ["kept:1"], "{repairs:?}");
        assert!(tar.exists(), "the unpacked tar is kept");
        assert!(fs::symlink_metadata(&p).is_ok(), "the blob is left alone");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A blob folder the engine may not read (permissions) drops nothing.
    /// Root reads through any mode, so as root this cannot be shown.
    #[cfg(unix)]
    #[test]
    fn start_up_keeps_images_when_the_blob_folder_is_unreadable() {
        use std::os::unix::fs::PermissionsExt;
        if crate::proc::is_root() {
            println!("skipped: running as root, whom a mode-000 folder does not stop");
            return;
        }
        let (root, store) = fresh("statperm");
        let a = put_blob(&store, &vec![6u8; 4096]);
        store.put_image(image(&store, "kept:1", std::slice::from_ref(&a))).unwrap();
        let tar = store.layer_tar_path(&a.0).unwrap();
        fs::create_dir_all(tar.parent().unwrap()).unwrap();
        fs::write(&tar, b"unpacked").unwrap();
        let blobs = root.join("blobs/sha256");
        fs::set_permissions(&blobs, fs::Permissions::from_mode(0o000)).unwrap();
        let repairs = store.check();
        fs::set_permissions(&blobs, fs::Permissions::from_mode(0o755)).unwrap();
        let repairs = repairs.unwrap();
        assert_eq!(names(&store), ["kept:1"], "{repairs:?}");
        assert!(tar.exists(), "the unpacked tar is kept");
        assert!(store.has_blob(&a.0, a.1), "the blob is kept");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A leftover of a process that is gone is found on every host, also
    /// where there is no /proc.
    #[cfg(unix)]
    #[test]
    fn a_leftover_of_a_live_process_is_kept() {
        let (root, _store) = fresh("liveleft");
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let name = format!("ingest.{}.3", child.id());
        let q = root.join("tmp").join(&name);
        fs::write(&q, b"half").unwrap();
        assert!(!leftover(&name, &q), "a live writer's file is not a leftover");
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(leftover(&name, &q), "once the writer is gone it is");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn writers_of_the_same_blob_at_once_leave_it_whole() {
        let (root, store) = fresh("same");
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        let got: Vec<(String, u64)> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8).map(|_| s.spawn(|| put_blob(&store, &data))).collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(got.windows(2).all(|w| w[0] == w[1]));
        assert!(store.has_blob(&got[0].0, got[0].1));
        assert_eq!(fs::read(store.blob_path(&got[0].0).unwrap()).unwrap(), data);
        assert_eq!(fs::read_dir(root.join("tmp")).unwrap().count(), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn zero_copy_ingest_file_hashes_renames_and_aborts_cleanly() {
        let (root, store) = fresh("ingest-fd");
        store.use_native_checks();
        let (tmp, file) = store.open_ingest_file().unwrap();
        assert!(tmp.starts_with(root.join("ingest")));
        let mut writer = file.try_clone().unwrap();
        drop(file);
        writer.write_all(b"zero-copy layer payload").unwrap();
        drop(writer);

        let (digest, size, pin) = store.finish_ingest_file(&tmp).unwrap();
        assert_eq!(digest, sha256_digest(b"zero-copy layer payload"));
        assert_eq!(size, b"zero-copy layer payload".len() as u64);
        assert!(!tmp.exists(), "staged file renamed into blobs/sha256");
        assert!(store.has_blob(&digest, size));
        assert_eq!(store.blobs_hashed(), 0, "stamped on finish");
        store.remove_if_unused(&digest).unwrap();
        assert!(store.has_blob(&digest, size), "held by pin");
        drop(pin);
        store.remove_if_unused(&digest).unwrap();
        assert!(!store.has_blob(&digest, size));

        let (aborted, f2) = store.open_ingest_file().unwrap();
        drop(f2);
        assert!(aborted.exists());
        store.abort_ingest_file(&aborted);
        assert!(!aborted.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn prune_unreferenced_blobs_sweeps_orphans_keeps_referenced_pinned_and_skips_damaged_index() {
        let (root, store) = fresh("prune-blobs");
        let kept = put_blob(&store, b"referenced-image-blob");
        store.put_image(image(&store, "app:1", std::slice::from_ref(&kept))).unwrap();

        let step_cached = put_blob(&store, b"step-cache-layer-blob");
        let still_needed_blob = put_blob(&store, b"live-container-or-handoff-blob");
        let pinned_live = put_blob(&store, b"in-flight-pinned-blob");
        let _pin = store.pin(&pinned_live.0);

        let orphan1 = put_blob(&store, b"orphaned-pull-blob-1");
        let orphan2 = put_blob(&store, b"orphaned-pull-blob-2");
        store.stamp(digest_hex(&orphan1.0).unwrap(), &store.blob_path(&orphan1.0).unwrap(), Some(orphan1.0.clone()));
        // Cached unpacked tar of orphan1 is freed and counted in reclaimed bytes.
        let (tar_path, tar_pin) = store
            .layer_tar(&orphan1.0, &sha256_digest(b"unpacked-orphan1"), &mut |w| w.write_all(b"unpacked-orphan1"))
            .unwrap();
        let tar_sz = fs::metadata(&tar_path).unwrap().len();
        drop(tar_pin);

        // Dead-PID leftover temp files are swept while live-PID temp files stay untouched.
        let dead_tmp = root.join("tmp").join("ingest.999999999.0");
        fs::write(&dead_tmp, b"aborted-ingest").unwrap();
        let mut live_ingest = store.ingest().unwrap();
        live_ingest.write_all(b"active-ingest").unwrap();

        let (count, reclaimed) = store
            .prune_unreferenced_blobs_with(std::slice::from_ref(&step_cached.0), &|d| d == still_needed_blob.0)
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(reclaimed, orphan1.1 + orphan2.1 + tar_sz + 14);
        assert!(!dead_tmp.exists(), "dead-PID tmp file swept");
        assert!(store.has_blob(&kept.0, kept.1));
        assert!(store.has_blob(&step_cached.0, step_cached.1));
        assert!(store.has_blob(&still_needed_blob.0, still_needed_blob.1));
        assert!(store.has_blob(&pinned_live.0, pinned_live.1));
        assert!(!store.has_blob(&orphan1.0, orphan1.1));
        assert!(!store.has_blob(&orphan2.0, orphan2.1));
        assert!(!tar_path.exists());
        assert!(store.known_diff_id(&orphan1.0).is_none());
        let (live_blob, live_blob_sz) = live_ingest.finish().unwrap();

        // Orphaned unpacked layer tar whose blob is already gone gets swept too.
        let orphan_tar_only = sha256_digest(b"tar-only-layer");
        let (orphan_tar_path, orphan_tar_pin) = store
            .layer_tar(&orphan_tar_only, &sha256_digest(b"tar-only-payload"), &mut |w| w.write_all(b"tar-only-payload"))
            .unwrap();
        let orphan_tar_sz = fs::metadata(&orphan_tar_path).unwrap().len();
        drop(orphan_tar_pin);
        assert!(orphan_tar_path.exists());

        // Dropping pins, image, and step-cache hold sweeps all four remaining blobs + orphan tar.
        drop(_pin);
        store.remove_image("app:1").unwrap();
        let (count2, reclaimed2) = store.prune_unreferenced_blobs(&[]).unwrap();
        assert_eq!(count2, 4);
        assert_eq!(
            reclaimed2,
            step_cached.1 + pinned_live.1 + still_needed_blob.1 + live_blob_sz + orphan_tar_sz
        );
        assert!(!store.has_blob(&live_blob, live_blob_sz));
        assert_eq!(fs::read_dir(root.join("blobs/sha256")).unwrap().count(), 0);
        assert!(!orphan_tar_path.exists());
        assert!(!store.has_prune_candidates(&[]).unwrap());

        // Corrupt images.json recovers without deadlocking on INDEX_LOCK and skips deletion.
        let survivor = put_blob(&store, b"keep-while-damaged");
        fs::write(root.join("images.json"), b"{not valid json").unwrap();
        assert_eq!(store.prune_unreferenced_blobs(&[]).unwrap(), (0, 0));
        assert!(store.has_blob(&survivor.0, survivor.1));
        assert!(!store.has_prune_candidates(&[]).unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn layer_tar_lru_eviction_keeps_newest_and_pinned_and_regenerates_evicted() {
        let (root, store) = fresh("layer-tar-lru");
        let p1 = vec![b'1'; 16_384];
        let p2 = vec![b'2'; 16_384];
        let p3 = vec![b'3'; 16_384];
        let d1 = sha256_digest(&p1);
        let d2 = sha256_digest(&p2);
        let d3 = sha256_digest(&p3);
        let b1 = put_blob(&store, b"compressed-1");
        let b2 = put_blob(&store, b"compressed-2");
        let b3 = put_blob(&store, b"compressed-3");

        let make = |blob: &(String, u64), payload: &[u8], diff: &str| {
            let bytes = payload.to_vec();
            store.layer_tar(&blob.0, diff, &mut |w| w.write_all(&bytes)).unwrap()
        };

        let (path1, pin1) = make(&b1, &p1, &d1);
        let sz1 = fs::metadata(&path1).unwrap().len();
        drop(pin1);
        std::thread::sleep(std::time::Duration::from_millis(25));

        let (path2, pin2) = make(&b2, &p2, &d2);
        let sz2 = fs::metadata(&path2).unwrap().len();
        drop(pin2);
        std::thread::sleep(std::time::Duration::from_millis(25));

        let (path3, pin3) = make(&b3, &p3, &d3);
        assert!(fs::metadata(&path3).unwrap().len() > 0);
        std::thread::sleep(std::time::Duration::from_millis(25));

        // Cache hit on b1 refreshes its mtime and tar_stamps entry without re-hashing or re-unpacking.
        let (_, hit_pin) = make(&b1, &p1, &d1);
        drop(hit_pin);
        let (_, hit_pin2) = make(&b1, &p1, &d1);
        drop(hit_pin2);
        assert_eq!(store.layer_tars_made(), 3);
        assert_eq!(store.blobs_hashed(), 0, "mtime refresh must keep tar_stamps valid");
        let m1 = fs::metadata(&path1).unwrap().modified().unwrap();
        let m2 = fs::metadata(&path2).unwrap().modified().unwrap();
        assert!(m1 > m2, "cache hit must advance b1 mtime past b2");

        // Stray non-tar files in layer-tars/ (stamps and temp files) must stay untouched.
        let stamp_tmp = root.join(LAYER_TARS).join("stamps.999.0.tmp");
        fs::write(&stamp_tmp, b"tmp").unwrap();

        // Cap fits 1 unpinned tar (sz1): b2 (oldest unpinned) is evicted; b1 (warmed) and b3 (pinned) stay.
        let (evicted, freed) = store.evict_layer_tars(sz1);
        assert_eq!((evicted, freed), (1, sz2));
        assert!(!path2.exists(), "oldest unpinned tar must be evicted");
        assert_eq!(store.layer_tar_size(&b2.0), 0);
        assert!(path1.exists(), "recently hit unpinned tar must stay warm");
        assert!(path3.exists(), "pinned tar must never be evicted");
        assert!(stamp_tmp.exists());

        // Evicted tar b2 is transparently regenerated with exact diff_id verification on next request.
        let bad_diff = sha256_digest(b"wrong-diff-id");
        assert!(
            store
                .layer_tar(&b2.0, &bad_diff, &mut |w| w.write_all(&p2))
                .is_err()
        );
        assert!(!path2.exists());

        let (regen_path, regen_pin) = make(&b2, &p2, &d2);
        assert_eq!(regen_path, path2);
        assert_eq!(fs::read(&regen_path).unwrap(), p2);
        assert_eq!(store.layer_tars_made(), 4);

        // Creating a new tar past the per-store cap auto-evicts the oldest unpinned tar (b3,
        // created before b1 was warmed and before b2 was regenerated) while keeping pinned b4.
        drop(pin3);
        drop(regen_pin);
        std::thread::sleep(std::time::Duration::from_millis(25));
        let p4 = vec![b'4'; 16_384];
        let d4 = sha256_digest(&p4);
        let b4 = put_blob(&store, b"compressed-4");
        store.set_layer_tar_cap_bytes(sz1 + sz2);
        let (path4, pin4) = make(&b4, &p4, &d4);
        assert!(path4.exists());
        assert!(!path3.exists(), "b3 (oldest unpinned) must be auto-evicted once total exceeds cap");
        assert!(path1.exists() && path2.exists(), "warmed b1 and regenerated b2 stay within cap");
        drop(pin4);

        assert_eq!(DEFAULT_LAYER_TAR_CAP_BYTES, 1 << 30);
        assert_eq!(parse_layer_tar_cap_bytes(None), DEFAULT_LAYER_TAR_CAP_BYTES);
        assert_eq!(parse_layer_tar_cap_bytes(Some("0")), 0);
        assert_eq!(parse_layer_tar_cap_bytes(Some(" 256 ")), 256 << 20);
        assert_eq!(parse_layer_tar_cap_bytes(Some("not-a-number")), DEFAULT_LAYER_TAR_CAP_BYTES);

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn layer_tar_cap_zero_evicts_all_unpinned_while_sparing_pinned() {
        let (root, store) = fresh("layer-tar-zero");
        let p1 = vec![b'a'; 8192];
        let p2 = vec![b'b'; 8192];
        let p3 = vec![b'c'; 8192];
        let (d1, d2, d3) = (sha256_digest(&p1), sha256_digest(&p2), sha256_digest(&p3));
        let b1 = put_blob(&store, b"blob-a");
        let b2 = put_blob(&store, b"blob-b");
        let b3 = put_blob(&store, b"blob-c");

        let (path1, pin1) = store.layer_tar(&b1.0, &d1, &mut |w| w.write_all(&p1)).unwrap();
        let (path2, pin2) = store.layer_tar(&b2.0, &d2, &mut |w| w.write_all(&p2)).unwrap();
        let (path3, pin3) = store.layer_tar(&b3.0, &d3, &mut |w| w.write_all(&p3)).unwrap();
        let sz1 = fs::metadata(&path1).unwrap().len();
        let sz2 = fs::metadata(&path2).unwrap().len();
        let sz3 = fs::metadata(&path3).unwrap().len();
        drop(pin2);
        drop(pin3);

        // With pin1 held, cap_bytes = 0 evicts only b2 and b3 while sparing b1.
        let (evicted, freed) = store.evict_layer_tars(0);
        assert_eq!((evicted, freed), (2, sz2 + sz3));
        assert!(path1.exists(), "pinned tar must survive cap_bytes = 0");
        assert!(!path2.exists() && !path3.exists());
        assert_eq!(store.layer_tar_size(&b1.0), sz1);
        assert_eq!(store.layer_tars_total_bytes(), sz1);

        // Once pin1 is dropped, cap_bytes = 0 evicts the last tar as well.
        drop(pin1);
        assert_eq!(store.evict_layer_tars(0), (1, sz1));
        assert!(!path1.exists());
        assert_eq!(store.layer_tars_total_bytes(), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_layer_tar_and_eviction_never_drops_pinned_tars() {
        let (root, store) = fresh("layer-tar-race");
        let payload = vec![b'r'; 16_384];
        let diff = sha256_digest(&payload);
        let blob = put_blob(&store, b"race-blob");
        let stop = std::sync::atomic::AtomicBool::new(false);

        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Acquire) {
                    let _ = store.evict_layer_tars(0);
                }
            });
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..40 {
                        let (path, pin) = store.layer_tar(&blob.0, &diff, &mut |w| w.write_all(&payload)).unwrap();
                        assert_eq!(fs::read(&path).expect("pinned layer tar vanished"), payload);
                        drop(pin);
                    }
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            stop.store(true, Ordering::Release);
        });
        assert!(store.evict_layer_tars(0).0 <= 1);
        assert_eq!(store.layer_tars_total_bytes(), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn layer_tar_zero_sleep_evicts_hit_before_newly_created_on_coarse_tick() {
        let (root, store) = fresh("layer-tar-zero-sleep");
        let payload_len = 8192;
        for round in 0..20u8 {
            let p1 = vec![round.wrapping_mul(2).wrapping_add(1); payload_len];
            let p2 = vec![round.wrapping_mul(2).wrapping_add(2); payload_len];
            let d1 = sha256_digest(&p1);
            let d2 = sha256_digest(&p2);
            let b1 = put_blob(&store, format!("blob-1-{round}").as_bytes());
            let b2 = put_blob(&store, format!("blob-2-{round}").as_bytes());

            // Create b1, hit b1 (cache hit updates mtime), then immediately create b2 with zero sleep.
            let (path1, pin1) = store.layer_tar(&b1.0, &d1, &mut |w| w.write_all(&p1)).unwrap();
            let sz1 = fs::metadata(&path1).unwrap().len();
            let (_, hit_pin1) = store.layer_tar(&b1.0, &d1, &mut |w| w.write_all(&p1)).unwrap();
            drop((pin1, hit_pin1));

            let (path2, pin2) = store.layer_tar(&b2.0, &d2, &mut |w| w.write_all(&p2)).unwrap();
            let sz2 = fs::metadata(&path2).unwrap().len();
            drop(pin2);

            let m1 = fs::metadata(&path1).unwrap().modified().unwrap();
            let m2 = fs::metadata(&path2).unwrap().modified().unwrap();
            assert!(
                m2 > m1,
                "round {round}: newly created b2 must have newer mtime than prior hit b1 ({m2:?} <= {m1:?})"
            );

            // Cap fits one tar: older hit b1 must be evicted while newly created b2 stays.
            assert_eq!(store.evict_layer_tars(sz2), (1, sz1), "round {round}");
            assert!(!path1.exists(), "round {round}: older hit b1 must be evicted");
            assert!(path2.exists(), "round {round}: newly created b2 must stay");

            assert_eq!(store.evict_layer_tars(0), (1, sz2));
        }
        assert_eq!(store.blobs_hashed(), 0, "all stamps remain valid across monotonic touch updates");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn single_copy_check_eviction_and_reconciliation_invariants() {
        let (root, store) = fresh("single-copy");
        let l_evicted = put_blob(&store, b"layer-evicted-bytes");
        let l_asleep = put_blob(&store, b"layer-asleep-bytes");
        let l_missing = put_blob(&store, b"layer-missing-bytes");
        let d_evicted = sha256_digest(b"tar-evicted");
        let d_asleep = sha256_digest(b"tar-asleep");
        let d_missing = sha256_digest(b"tar-missing");

        // 1. Put images whose configs stay on disk.
        let make_img = |name: &str, l: &(String, u64), diff_id: &str| {
            let mut img = image(&store, name, std::slice::from_ref(l));
            let cfg_bytes = format!(r#"{{"rootfs":{{"type":"layers","diff_ids":["{diff_id}"]}}}}"#).into_bytes();
            let cfg = put_blob(&store, &cfg_bytes);
            img.config_digest = cfg.0.clone();
            img.digest = cfg.0;
            img
        };
        let img_evicted = make_img("evicted:1", &l_evicted, &d_evicted);
        let img_asleep = make_img("asleep:1", &l_asleep, &d_asleep);
        let img_missing = make_img("missing:1", &l_missing, &d_missing);
        let d_nocfg = sha256_digest(b"tar-nocfg");
        let cfg_dropped_img = make_img("no-cfg:1", &l_asleep, &d_nocfg);
        for im in [&img_evicted, &img_asleep, &img_missing, &cfg_dropped_img] {
            store.put_image(im.clone()).unwrap();
        }

        // Mark only `l_evicted` unpacked, then try evicting while pinned vs unpinned.
        store
            .mark_layers_unpacked(&[(l_evicted.0.clone(), d_evicted.clone(), 4096)])
            .unwrap();
        let (tar_path, tar_pin) = store
            .layer_tar(&l_evicted.0, &d_evicted, &mut |w| w.write_all(b"tar-evicted"))
            .unwrap();
        let blob_pin = store.pin(&l_evicted.0);
        assert_eq!(store.evict_unpacked_blob(&l_evicted.0), 0, "pinned blob must be spared");
        assert!(store.blob_path(&l_evicted.0).unwrap().is_file());
        assert!(tar_path.is_file());
        drop(blob_pin);
        drop(tar_pin);

        let freed = store.evict_unpacked_blob(&l_evicted.0);
        assert!(freed >= l_evicted.1);
        assert!(!store.blob_path(&l_evicted.0).unwrap().exists());
        assert!(!tar_path.exists());

        // Delete `l_missing` (diff_id is None) and `cfg_dropped_img`'s config blob.
        fs::remove_file(store.blob_path(&l_missing.0).unwrap()).unwrap();
        fs::remove_file(store.blob_path(&cfg_dropped_img.config_digest).unwrap()).unwrap();

        // Store::check() keeps `evicted:1` (`diff_id.is_some()`), keeps `asleep:1`
        // (host blob present), and drops `missing:1` and `no-cfg:1`.
        store.check().unwrap();
        let mut left = names(&store);
        left.sort();
        assert_eq!(left, ["asleep:1", "evicted:1"]);

        // Reconcile on matching store_id when guest inventory still has `l_evicted`: keeps both.
        let store_id_1 = "0123456789abcdef0123456789abcdef";
        let inv_evicted = vec![(digest_hex(&l_evicted.0).unwrap().to_owned(), d_evicted.clone(), 8192)];
        assert!(store.reconcile_guest_layers(store_id_1, &inv_evicted).unwrap().is_empty());
        assert_eq!(store.guest_store_id().unwrap().as_deref(), Some(store_id_1));
        let updated_evicted = store.find("evicted:1").unwrap().unwrap();
        assert_eq!(updated_evicted.layers[0].unpacked_bytes, Some(8192));

        // Simulate data.img swap/wipe (different store_id + empty inventory):
        // drops `evicted:1` (unrecoverable) while retaining `asleep:1` (blob still in blobs/sha256/),
        // and clears any stale `diff_id` / `unpacked_bytes` if `asleep:1` had them marked before wipe.
        store
            .mark_layers_unpacked(&[(l_asleep.0.clone(), d_asleep.clone(), 2048)])
            .unwrap();
        let store_id_2 = "fedcba9876543210fedcba9876543210";
        let report = store.reconcile_guest_layers_report(store_id_2, &[]).unwrap();
        assert!(report.store_id_changed);
        assert_eq!(report.removed.len(), 1);
        assert_eq!(report.removed[0].name, "evicted:1");
        assert_eq!(store.guest_store_id().unwrap().as_deref(), Some(store_id_2));
        let survivor = store.find("asleep:1").unwrap().unwrap();
        assert!(store.has_blob(&l_asleep.0, l_asleep.1));
        assert_eq!(survivor.layers[0].diff_id, None, "stale diff_id cleared when store-id changed");
        assert_eq!(survivor.layers[0].unpacked_bytes, None);

        // Empty `inv_diff` with `l.diff_id.is_some()` clears stale state when host
        // blob is present and drops the image when the host blob is absent.
        store
            .mark_layers_unpacked(&[(l_asleep.0.clone(), d_asleep.clone(), 2048)])
            .unwrap();
        let inv_empty_asleep = vec![(digest_hex(&l_asleep.0).unwrap().to_owned(), String::new(), 2048)];
        let rep_empty_host_ok = store.reconcile_guest_layers_report(store_id_2, &inv_empty_asleep).unwrap();
        assert!(rep_empty_host_ok.removed.is_empty());
        let cleared = store.find("asleep:1").unwrap().unwrap();
        assert_eq!(cleared.layers[0].diff_id, None);
        assert_eq!(cleared.layers[0].unpacked_bytes, None);

        store
            .mark_layers_unpacked(&[(l_asleep.0.clone(), d_asleep.clone(), 2048)])
            .unwrap();
        fs::remove_file(store.blob_path(&l_asleep.0).unwrap()).unwrap();
        let rep_empty_host_gone = store.reconcile_guest_layers_report(store_id_2, &inv_empty_asleep).unwrap();
        assert_eq!(rep_empty_host_gone.removed.len(), 1);
        assert_eq!(rep_empty_host_gone.removed[0].name, "asleep:1");

        fs::remove_dir_all(&root).unwrap();
    }

    /// The kill tests run the write in a child process (this test binary
    /// again, one test selected) that dies at the kill point.
    #[cfg(all(feature = "fault-inject", unix))]
    mod kill_points {
        use super::*;
        use std::process::Command;

        const CHILD: &str = "KIRI_TEST_STORE_CHILD";

        fn in_child(root: &Path, test: &str, point: &str) {
            let st = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &format!("store::integ_tests::kill_points::{test}"), "--test-threads=1"])
                .env(CHILD, root)
                .env("KIRI_TEST_FAULT", point)
                .status()
                .unwrap();
            // Killed by the point, not ended by a panic or by running through.
            assert_eq!(std::os::unix::process::ExitStatusExt::signal(&st), Some(6), "the child died at {point}: {st}");
        }

        #[test]
        fn child_writes_a_blob_and_an_image() {
            let Some(root) = std::env::var_os(CHILD) else { return };
            let store = Store::open(PathBuf::from(root)).unwrap();
            let b = put_blob(&store, &vec![9u8; 200_000]);
            store.put_image(image(&store, "new:1", &[b])).unwrap();
            unreachable!("the kill point was not reached");
        }

        #[test]
        fn a_kill_at_any_point_of_a_commit_leaves_a_whole_store() {
            if std::env::var_os(CHILD).is_some() {
                return;
            }
            let want = sha256_digest(&vec![9u8; 200_000]);
            for point in ["blob-tmp", "blob-renamed", "index-tmp", "index-renamed"] {
                let (root, store) = fresh(&format!("kill-{point}"));
                let old = put_blob(&store, b"old layer");
                store.put_image(image(&store, "old:1", &[old])).unwrap();
                in_child(&root, "child_writes_a_blob_and_an_image", point);
                let store = Store::open(&root).unwrap();
                store.check().unwrap();
                assert_eq!(fs::read_dir(root.join("tmp")).unwrap().count(), 0, "{point}: tmp is empty");
                let leftovers: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).filter(|n| n.to_string_lossy().ends_with(".tmp")).collect();
                assert!(leftovers.is_empty(), "{point}: {leftovers:?}");
                let p = store.blob_path(&want).unwrap();
                if p.exists() {
                    assert_eq!(sha256_digest(&fs::read(&p).unwrap()), want, "{point}: a blob under its name is whole");
                }
                let n = names(&store);
                assert!(n == ["old:1"] || n == ["new:1", "old:1"], "{point}: {n:?}");
                if n.len() == 2 {
                    assert!(store.has_blob(&want, 200_000), "{point}: a recorded image has its blob");
                }
                fs::remove_dir_all(&root).unwrap();
            }
        }
    }
}

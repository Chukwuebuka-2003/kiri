//! containerd metadata kept by the daemon (DESIGN.md 3.1, 3.6, 3.7):
//! namespaces and, per namespace, content records, images, leases,
//! snapshots and containers; and one index of layers by diffID.
//!
//! In memory, persisted under `<data>/containerd/meta/` as JSON written by
//! temp file + rename (the pattern of `Engine::save`), synchronously before
//! a `Create`, `Update` or `Delete` replies: `namespaces.json`, then
//! `<namespace>/content.json`, `images.json`, `leases.json`,
//! `snapshots.json` and `containers.json`; `diffids-verified.json` for the index (only diffIDs Kiri computed;
//! the older `diffids.json` also held client labels and is not read).
//!
//! A content record says a blob is visible in a namespace; the bytes are
//! the blob store's, shared by every namespace and by Docker. Records never
//! hold a path: digests are checked (`digest_hex`) before they are stored.
//!
//! `moby` (Docker's objects) and `k8s.io` (CRI's) always exist: they are
//! listed whether or not a client made them, and cannot be deleted.
//! Namespace names follow containerd's identifier rule, so one is always a
//! safe path component; even so no name is ever used in a path here.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Namespaces that always exist.
pub const BUILTIN: [&str; 2] = [super::events::MOBY, "k8s.io"];
/// The most namespaces a client may make (DESIGN.md 9.5).
pub const MAX_NAMESPACES: usize = 1024;
/// Labels per object, and the size of one key and value together
/// (containerd's own limit).
pub const MAX_LABELS: usize = 256;
pub const MAX_LABEL_SIZE: usize = 4096;
/// containerd's identifier length limit.
const MAX_IDENTIFIER: usize = 76;
/// Leases per namespace, and of those without an expiry (DESIGN.md 9.5).
pub const MAX_LEASES: usize = 4096;
pub const MAX_LEASES_NO_EXPIRY: usize = 1024;
/// Resources one lease may hold.
pub const MAX_LEASE_RESOURCES: usize = 65_536;
/// The longest resource id a lease keeps (digests, ingest refs, snapshot
/// keys and image names are all well under it).
pub const MAX_RESOURCE_ID: usize = 1024;
/// Images per namespace, and the longest image name.
pub const MAX_IMAGES: usize = 65_536;
pub const MAX_IMAGE_NAME: usize = 4096;
/// The lease label that says when it ends (RFC 3339).
pub const EXPIRE: &str = "containerd.io/gc.expire";
/// The most snapshots and containers a namespace may hold (DESIGN.md 9.5).
pub const MAX_SNAPSHOTS: usize = 65_536;
pub const MAX_CONTAINERS: usize = 65_536;
/// Longest snapshot key, and longest container id.
pub const MAX_KEY: usize = 4096;
/// A namespace's metadata files, all together. A write that would take a
/// namespace over this (and grow it) fails; one that shrinks it never does.
pub const MAX_NAMESPACE_BYTES: u64 = 256 << 20;

pub type Labels = BTreeMap<String, String>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid(String),
    NotFound(String),
    Exists(String),
    Precondition(String),
    TooMany(String),
    /// Busy: try again (a ref another writer holds).
    Unavailable(String),
    Io(String),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

/// Unix time in nanoseconds, as records keep it.
pub type Nanos = u64;

pub fn now() -> Nanos {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

pub fn timestamp(n: Nanos) -> prost_types::Timestamp {
    prost_types::Timestamp { seconds: (n / 1_000_000_000) as i64, nanos: (n % 1_000_000_000) as i32 }
}

/// A blob visible in a namespace.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Content {
    pub size: i64,
    pub created: Nanos,
    pub updated: Nanos,
    #[serde(default)]
    pub labels: Labels,
}

/// What an image points at.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Target {
    pub media_type: String,
    pub digest: String,
    pub size: i64,
    #[serde(default)]
    pub annotations: Labels,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageRec {
    pub target: Target,
    pub created: Nanos,
    pub updated: Nanos,
    #[serde(default)]
    pub labels: Labels,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub created: Nanos,
    #[serde(default)]
    pub labels: Labels,
    /// (type, id): `content` + digest, `ingests` + ref, `images` + name,
    /// `snapshots/<snapshotter>` + key.
    #[serde(default)]
    pub resources: BTreeSet<(String, String)>,
}

impl Lease {
    /// When it ends, from its `containerd.io/gc.expire` label.
    pub fn expires(&self) -> Option<SystemTime> {
        self.labels.get(EXPIRE).and_then(|v| super::time::parse_rfc3339(v))
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SnapKind {
    #[default]
    Committed,
    Active,
    View,
}

/// A snapshot of the Kiri snapshotter (DESIGN.md 2.4). Its key is the
/// client's and is never used in a path; `id` is Kiri's, random hex, and is
/// what names its writable layer in the guest and its view on the host.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub kind: SnapKind,
    /// The parent's key; empty for none.
    #[serde(default)]
    pub parent: String,
    pub id: String,
    /// Committed: the blob (digest) whose unpacked layer this snapshot adds
    /// to its parent; None for an empty layer.
    #[serde(default)]
    pub layer: Option<String>,
    #[serde(default)]
    pub diff_id: Option<String>,
    pub created: Nanos,
    pub updated: Nanos,
    #[serde(default)]
    pub labels: Labels,
    /// An active snapshot an unpacker made to extract a layer into.
    #[serde(default)]
    pub extract: bool,
    /// What `Diff.Apply` put in this active snapshot: (blob, diffID).
    #[serde(default)]
    pub applied: Option<(String, String)>,
    /// A task has run on this active snapshot: its writable layer may
    /// hold changes, which Commit cannot take yet.
    #[serde(default)]
    pub used: bool,
}

/// A protobuf `Any`, kept as given.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnyRec {
    pub type_url: String,
    #[serde(default)]
    pub value: Vec<u8>,
}

/// A containerd container record (DESIGN.md 3.3).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerRec {
    #[serde(default)]
    pub labels: Labels,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub runtime: String,
    #[serde(default)]
    pub runtime_options: Option<AnyRec>,
    #[serde(default)]
    pub spec: Option<AnyRec>,
    #[serde(default)]
    pub snapshotter: String,
    #[serde(default)]
    pub snapshot_key: String,
    pub created: Nanos,
    pub updated: Nanos,
    #[serde(default)]
    pub extensions: BTreeMap<String, AnyRec>,
    #[serde(default)]
    pub sandbox: String,
}

/// One namespace's objects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Space {
    pub content: BTreeMap<String, Content>,
    pub images: BTreeMap<String, ImageRec>,
    pub leases: BTreeMap<String, Lease>,
    pub snapshots: BTreeMap<String, Snapshot>,
    pub containers: BTreeMap<String, ContainerRec>,
}

impl Space {
    pub fn is_empty(&self) -> bool {
        self.content.is_empty() && self.images.is_empty() && self.leases.is_empty() && self.snapshots.is_empty() && self.containers.is_empty()
    }

    /// Adds a resource to `lease` (the request's `containerd-lease`), if
    /// it named one. A lease that does not exist is containerd's NotFound.
    pub fn lease_add(&mut self, lease: Option<&str>, kind: &str, id: &str) -> Result<(), Error> {
        let Some(l) = lease else { return Ok(()) };
        let rec = self.leases.get_mut(l).ok_or_else(|| Error::NotFound(format!("lease {l:?}: not found")))?;
        if id.len() > MAX_RESOURCE_ID {
            return Err(Error::Invalid(format!("lease resource id over {MAX_RESOURCE_ID} bytes")));
        }
        if rec.resources.len() >= MAX_LEASE_RESOURCES {
            return Err(Error::TooMany(format!("lease {l:?} holds {MAX_LEASE_RESOURCES} resources already")));
        }
        rec.resources.insert((kind.to_owned(), id.to_owned()));
        Ok(())
    }
}

#[derive(Debug)]
pub struct Meta {
    /// None: kept in memory only (tests).
    dir: Option<PathBuf>,
    namespaces: Mutex<BTreeMap<String, Labels>>,
    spaces: Mutex<BTreeMap<String, Space>>,
    /// Layers by diffID: diffID → blob digest, and blob digest → diffID.
    diff_ids: Mutex<(BTreeMap<String, String>, BTreeMap<String, String>)>,
    /// A metadata file did not parse (kept aside as `*.corrupt-<time>`):
    /// what it held is unknown, so the collector deletes nothing.
    damaged: bool,
    /// [`MAX_NAMESPACE_BYTES`]; smaller in tests.
    max_bytes: u64,
}

impl Meta {
    /// The store under `data` (`<data>/containerd/meta`), loaded.
    pub fn open(data: &std::path::Path) -> io::Result<Meta> {
        let dir = data.join("containerd").join("meta");
        std::fs::create_dir_all(&dir)?;
        let namespaces = match std::fs::read(dir.join("namespaces.json")) {
            Ok(b) => {
                let all: BTreeMap<String, Labels> = serde_json::from_slice(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                // A file edited by hand keeps only what a client could have made.
                all.into_iter().filter(|(n, l)| validate_namespace(n).is_ok() && validate_labels(l).is_ok()).collect()
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e),
        };
        let mut spaces = BTreeMap::new();
        let mut damaged = false;
        for e in std::fs::read_dir(&dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !e.path().is_dir() || validate_namespace(&name).is_err() {
                continue;
            }
            let (space, bad) = load_space(&e.path());
            damaged |= bad;
            if !space.is_empty() {
                spaces.insert(name, space);
            }
        }
        let mut index = (BTreeMap::new(), BTreeMap::new());
        if let Ok(b) = std::fs::read(dir.join("diffids-verified.json")) {
            let pairs: Vec<(String, String)> = serde_json::from_slice(&b).unwrap_or_default();
            for (diff_id, digest) in pairs {
                if kiri_image::store::digest_hex(&diff_id).is_ok() && kiri_image::store::digest_hex(&digest).is_ok() {
                    index.1.insert(digest.clone(), diff_id.clone());
                    index.0.insert(diff_id, digest);
                }
            }
        }
        if damaged {
            crate::diag::warn!("containerd metadata damaged: storage collection deletes nothing until the *.corrupt-* files are dealt with", dir = dir.display());
        }
        Ok(Meta { dir: Some(dir), namespaces: Mutex::new(namespaces), spaces: Mutex::new(spaces), diff_ids: Mutex::new(index), damaged, max_bytes: MAX_NAMESPACE_BYTES })
    }

    #[cfg(test)]
    pub fn in_memory() -> Meta {
        Meta { dir: None, namespaces: Mutex::new(BTreeMap::new()), spaces: Mutex::new(BTreeMap::new()), diff_ids: Mutex::default(), damaged: false, max_bytes: MAX_NAMESPACE_BYTES }
    }

    /// Whether a metadata file could not be read: the collector then
    /// deletes nothing, since a record it cannot see may still be wanted.
    pub fn damaged(&self) -> bool {
        self.damaged
    }

    fn lock_index(&self) -> std::sync::MutexGuard<'_, (BTreeMap<String, String>, BTreeMap<String, String>)> {
        self.diff_ids.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The blob whose uncompressed tar has this diffID, if Kiri knows one.
    pub fn layer_for_diff_id(&self, diff_id: &str) -> Option<String> {
        self.lock_index().0.get(diff_id).cloned()
    }

    pub fn diff_id_of(&self, digest: &str) -> Option<String> {
        self.lock_index().1.get(digest).cloned()
    }

    /// Records that `digest` uncompresses to a tar with `diff_id`. Only for
    /// a diffID Kiri computed (on the host or in the guest), never a label
    /// or a config's claim. Both are checked digests; anything else is ignored.
    pub fn note_diff_id(&self, digest: &str, diff_id: &str) {
        if kiri_image::store::digest_hex(digest).is_err() || kiri_image::store::digest_hex(diff_id).is_err() {
            return;
        }
        let mut idx = self.lock_index();
        if idx.0.get(diff_id).is_some_and(|d| d == digest) {
            return;
        }
        idx.0.insert(diff_id.to_owned(), digest.to_owned());
        idx.1.insert(digest.to_owned(), diff_id.to_owned());
        let Some(dir) = &self.dir else { return };
        let pairs: Vec<(&String, &String)> = idx.0.iter().collect();
        if let Ok(json) = serde_json::to_vec(&pairs) {
            let tmp = dir.join("diffids-verified.json.tmp");
            if let Err(e) = write_durable(&tmp, &dir.join("diffids-verified.json"), &json) {
                crate::diag::warn!("saving the diffID index failed", error = e);
            }
        }
    }

    /// Forgets index entries whose blob is gone (after a collection).
    pub fn retain_diff_ids(&self, keep: impl Fn(&str) -> bool) {
        let mut idx = self.lock_index();
        let before = idx.0.len();
        idx.0.retain(|_, d| keep(d));
        idx.1.retain(|d, _| keep(d));
        if idx.0.len() == before {
            return;
        }
        let Some(dir) = &self.dir else { return };
        let pairs: Vec<(&String, &String)> = idx.0.iter().collect();
        if let Ok(json) = serde_json::to_vec(&pairs) {
            let tmp = dir.join("diffids-verified.json.tmp");
            let _ = write_durable(&tmp, &dir.join("diffids-verified.json"), &json);
        }
    }

    /// Kiri ids of every active snapshot: the guest keeps their writable layers.
    pub fn snapshot_writable_ids(&self) -> Vec<String> {
        self.lock_spaces().values().flat_map(|s| s.snapshots.values().filter(|n| n.kind == SnapKind::Active).map(|n| n.id.clone())).collect()
    }

    /// Blobs whose unpacked layers committed snapshots stand for.
    pub fn snapshot_layers(&self) -> Vec<String> {
        self.lock_spaces().values().flat_map(|s| s.snapshots.values().filter_map(|n| n.layer.clone())).collect()
    }

    fn lock_spaces(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Space>> {
        self.spaces.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads one namespace's objects without copying them all.
    pub fn read<T>(&self, ns: &str, f: impl FnOnce(&Space) -> T) -> T {
        let all = self.lock_spaces();
        match all.get(ns) {
            Some(s) => f(s),
            None => f(&Space::default()),
        }
    }

    /// Every namespace's objects, for the collector.
    pub fn spaces(&self) -> BTreeMap<String, Space> {
        self.lock_spaces().clone()
    }

    /// Changes one namespace's objects with `f`, then writes what changed
    /// before returning. If `f` fails or the write does, nothing changes.
    /// A namespace used for the first time comes into being, as in
    /// containerd (`ctr -n new images pull` makes `new`).
    pub fn mutate<T>(&self, ns: &str, f: impl FnOnce(&mut Space) -> Result<T, Error>) -> Result<T, Error> {
        validate_namespace(ns)?;
        let mut all = self.lock_spaces();
        let before = all.get(ns).cloned().unwrap_or_default();
        let mut next = before.clone();
        let out = f(&mut next)?;
        if next == before {
            return Ok(out);
        }
        if before.is_empty() {
            self.ensure_namespace(ns)?;
        }
        self.save_space(ns, &before, &next)?;
        if next.is_empty() {
            all.remove(ns);
        } else {
            all.insert(ns.to_owned(), next);
        }
        Ok(out)
    }

    fn ensure_namespace(&self, ns: &str) -> Result<(), Error> {
        let mut all = self.lock();
        if all.contains_key(ns) || BUILTIN.contains(&ns) {
            return Ok(());
        }
        if all.len() >= MAX_NAMESPACES {
            return Err(Error::TooMany(format!("at most {MAX_NAMESPACES} namespaces")));
        }
        all.insert(ns.to_owned(), Labels::new());
        self.save(&all).inspect_err(|_| {
            all.remove(ns);
        })
    }

    fn save_space(&self, ns: &str, before: &Space, next: &Space) -> Result<(), Error> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let dir = dir.join(ns);
        std::fs::create_dir_all(&dir)?;
        fn json<T: Serialize>(v: &T) -> Result<Vec<u8>, Error> {
            serde_json::to_vec(v).map_err(|e| Error::Io(e.to_string()))
        }
        // Every category's file as it would be: the changed ones encoded
        // now, the rest as they are on disk.
        let files: [(&str, Option<Vec<u8>>); 5] = [
            ("content.json", (before.content != next.content).then(|| json(&next.content)).transpose()?),
            ("images.json", (before.images != next.images).then(|| json(&next.images)).transpose()?),
            ("leases.json", (before.leases != next.leases).then(|| json(&next.leases)).transpose()?),
            ("snapshots.json", (before.snapshots != next.snapshots).then(|| json(&next.snapshots)).transpose()?),
            ("containers.json", (before.containers != next.containers).then(|| json(&next.containers)).transpose()?),
        ];
        let on_disk = |name: &str| std::fs::metadata(dir.join(name)).map_or(0, |m| m.len());
        let now: u64 = files.iter().map(|(n, _)| on_disk(n)).sum();
        let then: u64 = files.iter().map(|(n, j)| j.as_ref().map_or_else(|| on_disk(n), |j| j.len() as u64)).sum();
        if then > self.max_bytes && then > now {
            return Err(Error::TooMany(format!("namespace {ns:?} metadata would be {then} bytes: at most {}", self.max_bytes)));
        }
        for (name, j) in files {
            if let Some(j) = j {
                write_durable(&dir.join(format!("{name}.tmp")), &dir.join(name), &j)?;
            }
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Labels>> {
        self.namespaces.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, all: &BTreeMap<String, Labels>) -> Result<(), Error> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let json = serde_json::to_vec_pretty(all).map_err(|e| Error::Io(e.to_string()))?;
        let tmp = dir.join("namespaces.json.tmp");
        write_durable(&tmp, &dir.join("namespaces.json"), &json)?;
        Ok(())
    }

    /// Every namespace, by name, with its labels.
    pub fn namespaces(&self) -> Vec<(String, Labels)> {
        let mut all = self.lock().clone();
        for b in BUILTIN {
            all.entry(b.to_owned()).or_default();
        }
        all.into_iter().collect()
    }

    pub fn namespace(&self, name: &str) -> Result<Labels, Error> {
        validate_namespace(name)?;
        let all = self.lock();
        match all.get(name) {
            Some(l) => Ok(l.clone()),
            None if BUILTIN.contains(&name) => Ok(Labels::new()),
            None => Err(Error::NotFound(format!("namespace {name:?}: not found"))),
        }
    }

    pub fn create_namespace(&self, name: &str, labels: Labels) -> Result<(), Error> {
        validate_namespace(name)?;
        validate_labels(&labels)?;
        let mut all = self.lock();
        if all.contains_key(name) || BUILTIN.contains(&name) {
            return Err(Error::Exists(format!("namespace {name:?}: already exists")));
        }
        if all.len() >= MAX_NAMESPACES {
            return Err(Error::TooMany(format!("at most {MAX_NAMESPACES} namespaces")));
        }
        all.insert(name.to_owned(), labels);
        self.save(&all).inspect_err(|_| {
            all.remove(name);
        })
    }

    /// containerd's update: with no mask paths the labels are replaced;
    /// `labels` replaces them too; `labels.<key>` sets one (an empty value
    /// removes it). Other paths are refused. As in containerd, setting a
    /// label creates the namespace (its Go client's `SetLabel` relies on it).
    pub fn update_namespace(&self, name: &str, labels: Labels, paths: &[String]) -> Result<Labels, Error> {
        validate_namespace(name)?;
        let mut all = self.lock();
        let current = match all.get(name) {
            Some(l) => l.clone(),
            None if BUILTIN.contains(&name) => Labels::new(),
            None if all.len() >= MAX_NAMESPACES => return Err(Error::TooMany(format!("at most {MAX_NAMESPACES} namespaces"))),
            None => Labels::new(),
        };
        let mut next = current.clone();
        if paths.is_empty() {
            next = labels;
        } else {
            for p in paths {
                if p == "labels" {
                    next = labels.clone();
                } else if let Some(key) = p.strip_prefix("labels.") {
                    match labels.get(key).filter(|v| !v.is_empty()) {
                        Some(v) => next.insert(key.to_owned(), v.clone()),
                        None => next.remove(key),
                    };
                } else {
                    return Err(Error::Invalid(format!("cannot update {p:?} field on namespace {name:?}")));
                }
            }
        }
        next.retain(|_, v| !v.is_empty());
        validate_labels(&next)?;
        if next.is_empty() && !all.contains_key(name) {
            // Nothing set: nothing made.
            return Ok(next);
        }
        all.insert(name.to_owned(), next.clone());
        self.save(&all).inspect_err(|_| {
            all.insert(name.to_owned(), current);
        })?;
        Ok(next)
    }

    pub fn delete_namespace(&self, name: &str) -> Result<(), Error> {
        validate_namespace(name)?;
        if BUILTIN.contains(&name) {
            let why = if name == super::events::MOBY { "it is Docker's" } else { "it is the CRI's" };
            return Err(Error::Precondition(format!("namespace {name:?} cannot be deleted: {why}")));
        }
        if self.lock_spaces().get(name).is_some_and(|s| !s.is_empty()) {
            return Err(Error::Precondition(format!("namespace {name:?} must be empty, but it still has images, blobs or leases")));
        }
        let mut all = self.lock();
        let Some(labels) = all.remove(name) else { return Err(Error::NotFound(format!("namespace {name:?}: not found"))) };
        self.save(&all).inspect_err(|_| {
            all.insert(name.to_owned(), labels);
        })
    }
}

/// One namespace's files; a file that cannot be read leaves that kind empty
/// (and is said in the log) rather than stopping the daemon.
/// `bytes` at `to`, whole or not at all, and on the disk before this
/// returns: the temp file is synced (F_FULLFSYNC on macOS, which std's
/// sync_all uses), renamed over `to`, and the directory synced.
fn write_durable(tmp: &std::path::Path, to: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, to)?;
    #[cfg(unix)]
    if let Some(d) = to.parent() {
        std::fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}

fn load_space(dir: &std::path::Path) -> (Space, bool) {
    fn read<T: for<'de> Deserialize<'de> + Default>(dir: &std::path::Path, name: &str, bad: &mut bool) -> T {
        match std::fs::read(dir.join(name)) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                // Never read as empty: kept aside, and the store marked
                // damaged, so a collection does not delete what it held.
                let aside = dir.join(format!("{name}.corrupt-{}", now()));
                crate::diag::warn!("containerd metadata unreadable; kept aside", file = dir.join(name).display(), aside = aside.display(), error = e);
                let _ = std::fs::rename(dir.join(name), &aside);
                *bad = true;
                T::default()
            }),
            Err(_) => T::default(),
        }
    }
    let mut bad = std::fs::read_dir(dir).map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().contains(".json.corrupt-"))).unwrap_or(false);
    let mut s = Space {
        content: read(dir, "content.json", &mut bad),
        images: read(dir, "images.json", &mut bad),
        leases: read(dir, "leases.json", &mut bad),
        snapshots: read(dir, "snapshots.json", &mut bad),
        containers: read(dir, "containers.json", &mut bad),
    };
    s.snapshots.retain(|k, n| {
        validate_key(k).is_ok()
            && valid_kiri_id(&n.id)
            && n.layer.as_deref().is_none_or(|d| kiri_image::store::digest_hex(d).is_ok())
            && n.applied.as_ref().is_none_or(|(d, _)| kiri_image::store::digest_hex(d).is_ok())
    });
    s.containers.retain(|id, _| validate_identifier(id).is_ok());
    // A hand-edited file keeps only what a client could have made.
    s.content.retain(|d, _| kiri_image::store::digest_hex(d).is_ok());
    s.images.retain(|n, i| !n.is_empty() && kiri_image::store::digest_hex(&i.target.digest).is_ok());
    s.leases.retain(|id, _| validate_lease_id(id).is_ok());
    (s, bad)
}

/// A snapshot key: containerd takes any text (the unpacker's keys hold a
/// space and a digest); never a path here. Not empty, not too long, no
/// control characters.
pub fn validate_key(key: &str) -> Result<(), Error> {
    if key.is_empty() || key.len() > MAX_KEY || key.chars().any(char::is_control) {
        return Err(Error::Invalid(format!("invalid snapshot key {:?}", truncate(key))));
    }
    Ok(())
}

/// Kiri's own snapshot id: 64 lower-case hex digits, safe in any path.
pub fn valid_kiri_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A lease id: containerd takes any text (its Go client makes ids like
/// `123456-a_-Z`); never a path here. Not empty, not long, printable.
pub fn validate_lease_id(id: &str) -> Result<(), Error> {
    if id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control) {
        return Err(Error::Invalid(format!("lease id {:?}: empty, too long or not printable", truncate(id))));
    }
    Ok(())
}

/// An image name: any text containerd would take (it validates none), but
/// not empty, not too long, and no control characters.
pub fn validate_image_name(name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::Invalid("image name must not be empty".into()));
    }
    if name.len() > MAX_IMAGE_NAME || name.chars().any(char::is_control) {
        return Err(Error::Invalid(format!("image name {:?}: too long or not printable", truncate(name))));
    }
    Ok(())
}

/// containerd's field-mask update of a label set: no paths or `labels`
/// replaces them, `labels.<key>` sets one (an empty value removes it).
/// Paths that are not about labels are left for the caller (`other`).
pub fn apply_labels(current: &Labels, given: &Labels, paths: &[String], other: &mut dyn FnMut(&str) -> Result<(), Error>) -> Result<Labels, Error> {
    let mut next = current.clone();
    if paths.is_empty() {
        next = given.clone();
    } else {
        for p in paths {
            if p == "labels" {
                next = given.clone();
            } else if let Some(key) = p.strip_prefix("labels.") {
                match given.get(key).filter(|v| !v.is_empty()) {
                    Some(v) => next.insert(key.to_owned(), v.clone()),
                    None => next.remove(key),
                };
            } else {
                other(p)?;
            }
        }
    }
    next.retain(|_, v| !v.is_empty());
    validate_labels(&next)?;
    Ok(next)
}

/// containerd's identifier rule (`pkg/identifiers`): alphanumeric runs
/// joined by single `.`, `_` or `-`, at most 76 characters. So a name is
/// never empty, never `.` or `..`, and has no `/`, NUL or space.
pub fn validate_identifier(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err("identifier must not be empty".into());
    }
    if s.len() > MAX_IDENTIFIER {
        return Err(format!("identifier {:?} greater than maximum length ({MAX_IDENTIFIER} characters)", truncate(s)));
    }
    let mut after_sep = true;
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => after_sep = false,
            b'.' | b'_' | b'-' if !after_sep => after_sep = true,
            _ => return Err(format!("identifier {:?} must match ^[A-Za-z0-9]+(?:[._-](?:[A-Za-z0-9]+))*$", truncate(s))),
        }
    }
    if after_sep {
        return Err(format!("identifier {s:?} must match ^[A-Za-z0-9]+(?:[._-](?:[A-Za-z0-9]+))*$"));
    }
    Ok(())
}

fn truncate(s: &str) -> String {
    s.chars().take(80).collect()
}

pub fn validate_namespace(name: &str) -> Result<(), Error> {
    validate_identifier(name).map_err(|e| Error::Invalid(format!("namespace: {e}")))
}

pub fn validate_labels(labels: &Labels) -> Result<(), Error> {
    if labels.len() > MAX_LABELS {
        return Err(Error::Invalid(format!("{} labels: at most {MAX_LABELS}", labels.len())));
    }
    for (k, v) in labels {
        if k.is_empty() {
            return Err(Error::Invalid("label key must not be empty".into()));
        }
        if k.len() + v.len() > MAX_LABEL_SIZE {
            return Err(Error::Invalid(format!("label key and value length ({} bytes) greater than maximum size ({MAX_LABEL_SIZE} bytes)", k.len() + v.len())));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn identifiers() {
        for ok in ["default", "k8s.io", "moby", "a", "A9", "a-b_c.d", "x".repeat(76).as_str(), "1"] {
            assert!(validate_identifier(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "../x", "a/b", "/abs", "a..b", "a-", "-a", ".a", "a b", "a\0b", "é", "a--b", "a_.b", &"x".repeat(77), "version/../../etc"] {
            assert!(validate_identifier(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn builtins_always_exist_and_stay() {
        let m = Meta::in_memory();
        let names: Vec<String> = m.namespaces().into_iter().map(|n| n.0).collect();
        assert_eq!(names, ["k8s.io", "moby"]);
        assert!(m.namespace("moby").is_ok());
        assert!(matches!(m.delete_namespace("moby"), Err(Error::Precondition(_))));
        assert!(matches!(m.delete_namespace("k8s.io"), Err(Error::Precondition(_))));
        assert!(matches!(m.create_namespace("moby", Labels::new()), Err(Error::Exists(_))));
        // Their labels can still be set.
        assert_eq!(m.update_namespace("moby", labels(&[("a", "b")]), &[]).unwrap(), labels(&[("a", "b")]));
        assert_eq!(m.namespace("moby").unwrap(), labels(&[("a", "b")]));
    }

    #[test]
    fn create_get_update_delete() {
        let m = Meta::in_memory();
        m.create_namespace("default", labels(&[("containerd.io/defaults/snapshotter", "overlayfs")])).unwrap();
        assert!(matches!(m.create_namespace("default", Labels::new()), Err(Error::Exists(_))));
        assert!(matches!(m.namespace("nope"), Err(Error::NotFound(_))));
        let l = m.update_namespace("default", labels(&[("x", "1")]), &["labels.x".into()]).unwrap();
        assert_eq!(l, labels(&[("containerd.io/defaults/snapshotter", "overlayfs"), ("x", "1")]));
        let l = m.update_namespace("default", Labels::new(), &["labels.containerd.io/defaults/snapshotter".into()]).unwrap();
        assert_eq!(l, labels(&[("x", "1")]), "an absent value removes the label");
        let l = m.update_namespace("default", labels(&[("y", "2")]), &[]).unwrap();
        assert_eq!(l, labels(&[("y", "2")]), "no mask replaces them");
        assert!(matches!(m.update_namespace("default", Labels::new(), &["name".into()]), Err(Error::Invalid(_))));
        assert!(m.update_namespace("nope", Labels::new(), &[]).is_ok_and(|l| l.is_empty()) && m.namespace("nope").is_err());
        m.update_namespace("made", labels(&[("k", "v")]), &["labels.k".into()]).unwrap();
        assert_eq!(m.namespace("made").unwrap(), labels(&[("k", "v")]), "setting a label makes the namespace, as containerd's SetLabel does");
        m.delete_namespace("default").unwrap();
        assert!(matches!(m.delete_namespace("default"), Err(Error::NotFound(_))));
    }

    #[test]
    fn traversal_and_oversized_input_are_refused() {
        let m = Meta::in_memory();
        for bad in ["../etc", "..", "a/b", "", "a\0", &"n".repeat(1000)] {
            assert!(matches!(m.create_namespace(bad, Labels::new()), Err(Error::Invalid(_))), "{bad:?}");
            assert!(matches!(m.namespace(bad), Err(Error::Invalid(_))), "{bad:?}");
            assert!(matches!(m.delete_namespace(bad), Err(Error::Invalid(_))), "{bad:?}");
        }
        let big = labels(&[("k", &"v".repeat(MAX_LABEL_SIZE))]);
        assert!(matches!(m.create_namespace("a", big), Err(Error::Invalid(_))));
        let many: Labels = (0..=MAX_LABELS).map(|i| (format!("k{i}"), "v".into())).collect();
        assert!(matches!(m.create_namespace("a", many), Err(Error::Invalid(_))));
    }

    #[test]
    fn namespaces_are_capped() {
        let m = Meta::in_memory();
        for i in 0..MAX_NAMESPACES {
            m.create_namespace(&format!("n{i}"), Labels::new()).unwrap();
        }
        assert!(matches!(m.create_namespace("one-more", Labels::new()), Err(Error::TooMany(_))));
    }

    #[test]
    fn a_namespace_has_a_total_size_cap() {
        let dir = std::env::temp_dir().join(format!("kiri-meta-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut m = Meta::open(&dir).unwrap();
        m.max_bytes = 64 << 10;
        let lease = |n: usize| (format!("l{n}"), Lease { created: 0, labels: labels(&[("pad", &"x".repeat(3000))]), resources: Default::default() });
        let mut n = 0;
        let err = loop {
            match m.mutate("capped", |s| {
                let (k, l) = lease(n);
                s.leases.insert(k, l);
                Ok(())
            }) {
                Ok(()) => n += 1,
                Err(e) => break e,
            }
            assert!(n < 100, "never refused");
        };
        assert!(matches!(err, Error::TooMany(_)), "{err:?}");
        assert!(n > 10);
        // The refused write changed nothing, and shrinking still works.
        assert_eq!(m.read("capped", |s| s.leases.len()), n);
        m.mutate("capped", |s| {
            s.leases.remove("l0");
            Ok(())
        })
        .unwrap();
        // Another namespace has its own allowance.
        m.mutate("other", |s| {
            let (k, l) = lease(0);
            s.leases.insert(k, l);
            Ok(())
        })
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_across_opens() {
        let dir = std::env::temp_dir().join(format!("kiri-meta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let m = Meta::open(&dir).unwrap();
        m.create_namespace("kept", labels(&[("a", "b")])).unwrap();
        m.create_namespace("gone", Labels::new()).unwrap();
        m.delete_namespace("gone").unwrap();
        drop(m);
        let m = Meta::open(&dir).unwrap();
        assert_eq!(m.namespace("kept").unwrap(), labels(&[("a", "b")]));
        assert!(m.namespace("gone").is_err());
        // A hand-edited file with a bad name keeps the rest.
        std::fs::write(dir.join("containerd/meta/namespaces.json"), r#"{"../x":{},"ok":{}}"#).unwrap();
        let m = Meta::open(&dir).unwrap();
        let names: Vec<String> = m.namespaces().into_iter().map(|n| n.0).collect();
        assert_eq!(names, ["k8s.io", "moby", "ok"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unreadable_metadata_is_kept_aside_and_marks_the_store_damaged() {
        let dir = std::env::temp_dir().join(format!("kiri-meta-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ns_dir = dir.join("containerd/meta/default");
        std::fs::create_dir_all(&ns_dir).unwrap();
        // A truncated file, as a crash before the data reached the disk leaves.
        std::fs::write(ns_dir.join("content.json"), b"{\"sha256:").unwrap();
        let m = Meta::open(&dir).unwrap();
        assert!(m.damaged(), "a file that does not parse loaded as an empty store");
        let aside = std::fs::read_dir(&ns_dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("content.json.corrupt-"));
        assert!(aside, "the unreadable file is kept");
        drop(m);
        // It stays damaged (no collection deletes) while the bad copy is there.
        assert!(Meta::open(&dir).unwrap().damaged());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

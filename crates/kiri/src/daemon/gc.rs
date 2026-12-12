//! One collector for Docker's images and every containerd namespace
//! (DESIGN.md 3.6): mark and sweep over the blob store.
//!
//! Roots:
//! - Docker: every image in `images.json` (its index, manifest, config and
//!   layers, and whatever a stored index or manifest names), and the layers
//!   and image of every Docker container;
//! - each namespace: images (unless expired: `containerd.io/gc.expire`,
//!   kept while a `gc.bref.image` names a live image), content labelled
//!   `containerd.io/gc.root`, and unexpired leases with what they hold
//!   (`containerd.io/gc.flat` leases hold only that, not what it names).
//!
//! Snapshots (the Kiri snapshotter, under any of its names): roots are those
//! a lease holds, those labelled `containerd.io/gc.root`, and every
//! container's `snapshot_key`; `containerd.io/gc.ref.snapshot.<name>`
//! labels on content, images and containers reach them, a snapshot reaches
//! its parent, and its own `gc.ref.content*` labels reach content. A
//! committed snapshot keeps its layer's blob; a swept one takes its rootfs
//! view and, if a task wrote to it, its writable layer in the guest.
//!
//! Edges: an image's target; `containerd.io/gc.ref.content*` labels on
//! content records and images. In `moby` (Docker's), the stored manifests
//! themselves, since Docker writes no labels.
//!
//! Sweep: content records nothing reaches (per namespace), expired images
//! and leases, ingests idle for 10 minutes that no lease holds, and then
//! the blob files a namespace gave up (a record or a snapshot swept, or one
//! Docker's removal left because a namespace held it: [`Gc::hand_over`])
//! that no namespace and no Docker image reaches and nothing in the process
//! holds (`Store::pin`). Docker deletes the blobs of its own images as it
//! removes them, and other blobs in the store (the step cache's, a build's)
//! are not a namespace's: only blobs a namespace held are swept here. A blob
//! newer than the oldest Docker job in flight (a pull, a load, a commit, a
//! build that writes blobs before it records its image) is left for the
//! next round.
//!
//! When: synchronously for `Images.Delete{sync}`, `Leases.Delete{sync}`,
//! `docker rmi` and `docker image prune`; at start (which also clears a
//! crash's leftovers in `tmp/`); and in the background after deletions and
//! every few minutes (for expiries), never more than 2 % of the time.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use super::engine::Engine;
use super::meta::{self, Space};

/// The label prefixes that are edges.
const REF_CONTENT: &str = "containerd.io/gc.ref.content";
const ROOT: &str = "containerd.io/gc.root";
const FLAT: &str = "containerd.io/gc.flat";
const BREF_IMAGE: &str = "containerd.io/gc.bref.image";
const REF_SNAPSHOT: &str = "containerd.io/gc.ref.snapshot.";
/// How often the background collection runs with nothing asking for it.
const PERIOD: Duration = Duration::from_secs(300);

#[derive(Debug, Default)]
pub struct Gc {
    /// Shared by whoever puts a blob in place and records it in one step
    /// (a content commit); held alone by a collection.
    pub lock: RwLock<()>,
    jobs: Mutex<BTreeMap<u64, SystemTime>>,
    next: AtomicU64,
    /// Blobs a namespace gave up that are still in the store: looked at
    /// again by the next collection.
    pending: Mutex<BTreeSet<String>>,
    wake: (Mutex<bool>, Condvar),
}

/// A Docker job that writes blobs before it records them; see the module docs.
#[derive(Debug)]
pub struct Job<'a> {
    gc: &'a Gc,
    id: u64,
}

impl Drop for Job<'_> {
    fn drop(&mut self) {
        self.gc.jobs.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
    }
}

/// What a collection removed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub records: usize,
    pub images: usize,
    pub leases: usize,
    pub ingests: usize,
    pub blobs: usize,
    pub bytes: u64,
    pub tmp: usize,
    pub snapshots: usize,
}

impl Gc {
    pub fn job(&self) -> Job<'_> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        // A second back, for filesystems that keep whole-second times.
        self.jobs.lock().unwrap_or_else(|e| e.into_inner()).insert(id, SystemTime::now() - Duration::from_secs(1));
        Job { gc: self, id }
    }

    fn oldest_job(&self) -> Option<SystemTime> {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner()).values().min().copied()
    }

    /// Blobs Docker's removal of an image left because a namespace held
    /// them: the collector deletes them once nothing does.
    pub fn hand_over(&self, digests: impl IntoIterator<Item = String>) {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).extend(digests);
        self.schedule();
    }

    /// Whether a blob last changed at `mtime` may belong to a Docker job
    /// still in flight.
    pub fn too_new(&self, mtime: SystemTime) -> bool {
        self.oldest_job().is_some_and(|f| mtime >= f)
    }

    /// Asks the background collector to run soon.
    pub fn schedule(&self) {
        let (m, c) = &self.wake;
        *m.lock().unwrap_or_else(|e| e.into_inner()) = true;
        c.notify_one();
    }

    pub fn read(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.lock.read().unwrap_or_else(|e| e.into_inner())
    }
}

/// What containerd's namespaces hold of the blobs a Docker removal is
/// about to delete (`kiri_image::store::Keeper`): a content record, a
/// snapshot's layer, or a blob new enough to belong to a job in flight.
/// Those stay, handed over to the collector.
pub fn keeper(engine: &Arc<Engine>) -> kiri_image::store::Keeper {
    let weak = Arc::downgrade(engine);
    Arc::new(move |digests: &[String]| {
        let Some(engine) = weak.upgrade() else { return HashSet::new() };
        let spaces = engine.meta.spaces();
        let mut held = HashSet::new();
        for d in digests {
            let named = spaces.values().any(|s| s.content.contains_key(d) || s.snapshots.values().any(|n| n.layer.as_deref() == Some(d.as_str())));
            let new = || engine.store.blob_path(d).ok().and_then(|p| std::fs::metadata(p).ok()).and_then(|m| m.modified().ok()).is_some_and(|t| engine.gc.too_new(t));
            if named || new() {
                held.insert(d.clone());
            }
        }
        if !held.is_empty() {
            engine.gc.hand_over(held.iter().cloned());
        }
        held
    })
}

/// True when a fresh/idle daemon has any containerd metadata, open ingests,
/// or leftover temp files worth running the startup collection pass over.
fn has_startup_work(engine: &Engine) -> bool {
    if !engine.meta.spaces().is_empty() || engine.ingests.count() > 0 {
        return true;
    }
    let tmp = engine.store.root().join("tmp");
    let Ok(rd) = std::fs::read_dir(&tmp) else { return false };
    for entry in rd.flatten() {
        if entry.file_name() == "ingest" {
            if std::fs::read_dir(entry.path()).ok().is_some_and(|mut d| d.next().is_some()) {
                return true;
            }
            continue;
        }
        return true;
    }
    false
}

/// Runs a collection at start (when there is persisted containerd/tmp state),
/// then in the background.
pub fn start(engine: Arc<Engine>) {
    let _ = std::thread::Builder::new().name("kiri-gc".into()).spawn(move || {
        if has_startup_work(&engine) {
            match collect(&engine, true) {
                Ok(r) if r != Report::default() => crate::diag::info!("storage collected at start", blobs = r.blobs, bytes = r.bytes, records = r.records, leases = r.leases, ingests = r.ingests, tmp = r.tmp),
                Ok(_) => {}
                Err(e) => crate::diag::warn!("storage collection failed", error = e),
            }
        }
        let mut not_before = Instant::now();
        loop {
            {
                let (m, c) = &engine.gc.wake;
                let mut asked = m.lock().unwrap_or_else(|e| e.into_inner());
                if !*asked {
                    asked = c.wait_timeout(asked, PERIOD).unwrap_or_else(|e| e.into_inner()).0;
                }
                *asked = false;
            }
            // Deletions come in bursts: gather them, and keep to 2 %.
            std::thread::sleep(Duration::from_secs(1).max(not_before.saturating_duration_since(Instant::now())));
            let t0 = Instant::now();
            if let Err(e) = collect(&engine, false) {
                crate::diag::warn!("storage collection failed", error = e);
            }
            not_before = Instant::now() + t0.elapsed() * 50;
        }
    });
}

/// The digests a manifest or index blob names, if `digest` is one.
fn children(store: &kiri_image::Store, digest: &str, size: Option<u64>) -> Vec<String> {
    // Only small JSON documents are worth opening.
    if size.or_else(|| store.blob_size(digest)).is_none_or(|s| s > kiri_image::oci::MAX_MANIFEST) {
        return Vec::new();
    }
    let Ok(bytes) = store.read_manifest(digest) else { return Vec::new() };
    if bytes.first() != Some(&b'{') {
        return Vec::new();
    }
    match kiri_image::oci::Manifest::parse(&bytes) {
        Ok(m) => m.children().map(|d| d.digest.clone()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Every blob Docker's images and containers need.
pub fn docker_closure(engine: &Engine) -> io::Result<HashSet<String>> {
    let store = &engine.store;
    let mut keep = HashSet::new();
    let mut todo: Vec<String> = Vec::new();
    for i in store.images()? {
        todo.push(i.digest.clone());
        // The manifest containerd clients are shown for an image with none.
        todo.extend(kiri_image::oci::is_local(&i).then(|| kiri_image::oci::manifest_digest_of(store, &i).ok()).flatten());
        todo.extend(i.index_digest.clone());
        todo.push(i.config_digest.clone());
        todo.extend(i.layers.iter().map(|l| l.digest.clone()));
    }
    for (layers, image) in engine.each(|c| Some((c.layers.iter().chain(&c.spec.volume_layers).cloned().collect::<Vec<_>>(), c.spec.image_id.clone()))) {
        todo.extend(layers);
        todo.push(image);
    }
    while let Some(d) = todo.pop() {
        if kiri_image::store::digest_hex(&d).is_err() || !keep.insert(d.clone()) {
            continue;
        }
        todo.extend(children(store, &d, None));
    }
    Ok(keep)
}

fn expired(labels: &meta::Labels, now: SystemTime) -> bool {
    labels.get(meta::EXPIRE).and_then(|v| super::time::parse_rfc3339(v)).is_some_and(|t| t <= now)
}

/// What one namespace keeps: content digests, image names, lease ids, ingest refs.
#[derive(Debug, Default)]
pub struct Marks {
    pub content: HashSet<String>,
    pub images: HashSet<String>,
    pub leases: HashSet<String>,
    pub ingests: HashSet<String>,
    pub snapshots: HashSet<String>,
}

/// The snapshot keys `gc.ref.snapshot.<name>` labels name, for Kiri's names.
fn snapshot_refs(labels: &meta::Labels) -> impl Iterator<Item = String> + '_ {
    labels.iter().filter(|(k, _)| k.strip_prefix(REF_SNAPSHOT).is_some_and(|sn| super::containerd::snapshots::is_ours(sn.split('/').next().unwrap_or_default()))).map(|(_, v)| v.clone())
}

/// Marks one namespace. `structural`: follow stored manifests too (moby).
pub fn mark(space: &Space, now: SystemTime, structural: Option<&kiri_image::Store>) -> Marks {
    let mut m = Marks::default();
    let mut todo: Vec<String> = Vec::new();
    let mut snaps: Vec<String> = Vec::new();
    // Content named only (a flat lease): kept, its labels not followed.
    let mut flat: Vec<String> = Vec::new();
    for (id, l) in &space.leases {
        if expired(&l.labels, now) {
            continue;
        }
        m.leases.insert(id.clone());
        let is_flat = l.labels.contains_key(FLAT);
        for (kind, rid) in &l.resources {
            match kind.as_str() {
                "content" if is_flat => flat.push(rid.clone()),
                "content" => todo.push(rid.clone()),
                "ingests" => {
                    m.ingests.insert(rid.clone());
                }
                "images" => {
                    m.images.insert(rid.clone());
                }
                k if k.strip_prefix("snapshots/").is_some_and(super::containerd::snapshots::is_ours) => snaps.push(rid.clone()),
                _ => {}
            }
        }
    }
    for (name, i) in &space.images {
        if !expired(&i.labels, now) {
            m.images.insert(name.clone());
        }
    }
    // An expired image stays while the image its back-reference names does.
    for (name, i) in &space.images {
        if expired(&i.labels, now) && i.labels.iter().any(|(k, v)| (k == BREF_IMAGE || k.starts_with(&format!("{BREF_IMAGE}."))) && m.images.contains(v)) {
            m.images.insert(name.clone());
        }
    }
    for name in &m.images {
        if let Some(i) = space.images.get(name) {
            todo.push(i.target.digest.clone());
            todo.extend(i.labels.iter().filter(|(k, _)| k.starts_with(REF_CONTENT)).map(|(_, v)| v.clone()));
            snaps.extend(snapshot_refs(&i.labels));
        }
    }
    for (d, c) in &space.content {
        if c.labels.contains_key(ROOT) {
            todo.push(d.clone());
        }
    }
    // Containers are records a client keeps: what they name stays.
    for c in space.containers.values() {
        if !c.snapshot_key.is_empty() {
            snaps.push(c.snapshot_key.clone());
        }
        todo.extend(c.labels.iter().filter(|(k, _)| k.starts_with(REF_CONTENT)).map(|(_, v)| v.clone()));
        snaps.extend(snapshot_refs(&c.labels));
    }
    for (k, n) in &space.snapshots {
        if n.labels.contains_key(ROOT) {
            snaps.push(k.clone());
        }
    }
    for d in flat {
        m.content.insert(d);
    }
    // Content and snapshots reach each other through labels: until neither grows.
    while !todo.is_empty() || !snaps.is_empty() {
        while let Some(d) = todo.pop() {
            if !m.content.insert(d.clone()) {
                continue;
            }
            if let Some(c) = space.content.get(&d) {
                todo.extend(c.labels.iter().filter(|(k, _)| k.starts_with(REF_CONTENT)).map(|(_, v)| v.clone()));
                snaps.extend(snapshot_refs(&c.labels));
            }
            if let Some(store) = structural {
                todo.extend(children(store, &d, None));
            }
        }
        while let Some(k) = snaps.pop() {
            let Some(n) = space.snapshots.get(&k) else { continue };
            if !m.snapshots.insert(k) {
                continue;
            }
            if !n.parent.is_empty() {
                snaps.push(n.parent.clone());
            }
            todo.extend(n.labels.iter().filter(|(k, _)| k.starts_with(REF_CONTENT)).map(|(_, v)| v.clone()));
            snaps.extend(snapshot_refs(&n.labels));
        }
    }
    m
}

/// One collection. `at_start` also clears temporary files a crashed
/// daemon left (not the named ingests, which resume).
/// What a collection takes out of one namespace.
#[derive(Default)]
struct Gone {
    content: Vec<String>,
    images: Vec<String>,
    leases: Vec<String>,
    snapshots: Vec<(String, meta::Snapshot)>,
}

/// Removes from the live space `s` what the collection found unreferenced
/// in its copy and `live` (marks of `s` itself) still does not reach; a
/// reference added since the copy keeps its object. What went, returned.
fn sweep(s: &mut Space, gone: Gone, live: &Marks, keep_content: &dyn Fn(&str) -> bool) -> Gone {
    let mut done = Gone::default();
    for (k, n) in gone.snapshots {
        let still = s.snapshots.get(&k).is_some_and(|cur| cur.id == n.id);
        if still && !live.snapshots.contains(&k) && !super::containerd::tasks::live_on(&n.id) {
            s.snapshots.remove(&k);
            done.snapshots.push((k, n));
        }
    }
    for d in gone.content {
        if !live.content.contains(&d) && !keep_content(&d) && s.content.remove(&d).is_some() {
            done.content.push(d);
        }
    }
    for n in gone.images {
        if !live.images.contains(&n) && s.images.remove(&n).is_some() {
            done.images.push(n);
        }
    }
    for l in gone.leases {
        if !live.leases.contains(&l) && s.leases.remove(&l).is_some() {
            done.leases.push(l);
        }
    }
    done
}

pub fn collect(engine: &Engine, at_start: bool) -> io::Result<Report> {
    let _w = engine.gc.lock.write().unwrap_or_else(|e| e.into_inner());
    if engine.meta.damaged() {
        // A metadata file did not parse: the records it held are unknown,
        // and their blobs and snapshots may still be wanted.
        return Ok(Report::default());
    }
    let store = &engine.store;
    let now = SystemTime::now();
    let mut report = Report::default();
    let mut keep = docker_closure(engine)?;
    // The blobs to look at once the namespaces are swept: those handed over
    // or left before, and those whose records or snapshots go now.
    let mut candidates: BTreeSet<String> = std::mem::take(&mut *engine.gc.pending.lock().unwrap_or_else(|e| e.into_inner()));
    let mut leased_ingests: BTreeSet<(String, String)> = BTreeSet::new();

    let docker_names: HashSet<String> = store.images()?.iter().map(|i| super::containerd::moby::full_name(&i.name)).collect();
    for (ns, space) in engine.meta.spaces() {
        let moby = ns == super::events::MOBY;
        // moby's image records only add labels to Docker's images: they
        // are not roots, and go with the Docker image.
        let marks = if moby {
            let mut m = mark(&Space { images: BTreeMap::new(), ..space.clone() }, now, Some(store));
            m.images = space.images.keys().filter(|n| docker_names.contains(*n)).cloned().collect();
            m
        } else {
            mark(&space, now, None)
        };
        for r in &marks.ingests {
            leased_ingests.insert((ns.clone(), r.clone()));
        }
        // In moby, a record of a blob Docker still uses stays: it carries labels.
        let gone_content: Vec<String> = space.content.keys().filter(|d| !marks.content.contains(*d) && !(moby && keep.contains(*d))).cloned().collect();
        let gone_images: Vec<String> = space.images.keys().filter(|n| !marks.images.contains(*n)).cloned().collect();
        let gone_leases: Vec<String> = space.leases.keys().filter(|l| !marks.leases.contains(*l)).cloned().collect();
        // A task's snapshot stays while the task does, whatever names it.
        let gone_snapshots: Vec<(String, meta::Snapshot)> = space
            .snapshots
            .iter()
            .filter(|(k, n)| !marks.snapshots.contains(*k) && !super::containerd::tasks::live_on(&n.id))
            .map(|(k, n)| (k.clone(), n.clone()))
            .collect();
        let mut kept_content: Vec<String> = space.content.keys().filter(|d| !gone_content.contains(d)).cloned().collect();
        let mut kept_layers: Vec<String> = space.snapshots.iter().filter(|(k, _)| !gone_snapshots.iter().any(|(g, _)| g == *k)).filter_map(|(_, n)| n.layer.clone()).collect();
        if !gone_content.is_empty() || !gone_images.is_empty() || !gone_leases.is_empty() || !gone_snapshots.is_empty() {
            let gone = Gone { content: gone_content, images: gone_images, leases: gone_leases, snapshots: gone_snapshots };
            // The marks above came from a copy: checked again against the
            // live namespace, under its lock, before anything goes.
            let r = engine.meta.mutate(&ns, |s| {
                let live = if moby {
                    let mut m = mark(&Space { images: BTreeMap::new(), ..s.clone() }, now, Some(store));
                    m.images = s.images.keys().filter(|n| docker_names.contains(*n)).cloned().collect();
                    m
                } else {
                    mark(s, now, None)
                };
                let done = sweep(s, gone, &live, &|d| moby && keep.contains(d));
                Ok((done, s.content.keys().cloned().collect::<Vec<_>>(), s.snapshots.values().filter_map(|n| n.layer.clone()).collect::<Vec<_>>()))
            });
            let (done, live_content, live_layers) = match r {
                Ok(v) => v,
                Err(e) => {
                    crate::diag::warn!("collection: metadata not written; nothing removed in this namespace", namespace = ns, error = format!("{e:?}"));
                    keep.extend(space.content.keys().cloned());
                    keep.extend(space.snapshots.values().filter_map(|n| n.layer.clone()));
                    continue;
                }
            };
            kept_content = live_content;
            kept_layers = live_layers;
            report.records += done.content.len();
            report.images += done.images.len();
            report.leases += done.leases.len();
            report.snapshots += done.snapshots.len();
            candidates.extend(done.content.iter().cloned());
            candidates.extend(done.snapshots.iter().filter_map(|(_, n)| n.layer.clone()));
            for (_, n) in &done.snapshots {
                let _ = super::containerd::layerfs::remove_view(&super::containerd::snapshots::view_root().join(&ns).join(&n.id));
                if n.kind == meta::SnapKind::Active && n.used {
                    engine.remove_writable(&n.id);
                }
            }
        }
        keep.extend(kept_content);
        // A committed snapshot is its layer: the blob stays with it.
        keep.extend(kept_layers);
    }

    report.ingests = engine.ingests.sweep(&|ns, r| leased_ingests.contains(&(ns.to_owned(), r.to_owned())), meta::now());

    let floor = engine.gc.oldest_job();
    let mut left = BTreeSet::new();
    for d in candidates {
        if keep.contains(&d) {
            continue;
        }
        let Some((size, mtime)) = store.blob_path(&d).ok().and_then(|p| std::fs::metadata(p).ok()).map(|m| (m.len(), m.modified().unwrap_or(std::time::UNIX_EPOCH))) else { continue };
        if floor.is_some_and(|f| mtime >= f) {
            left.insert(d);
            continue;
        }
        if store.delete_blob(&d) {
            report.blobs += 1;
            report.bytes += size;
        } else {
            // Held in the process (a save, a push, a pull): next time.
            left.insert(d);
        }
    }
    engine.gc.pending.lock().unwrap_or_else(|e| e.into_inner()).extend(left);
    engine.meta.retain_diff_ids(|d| store.blob_size(d).is_some());
    if at_start {
        report.tmp = clear_tmp(&store.root().join("tmp"));
    }
    Ok(report)
}

/// Removes download and load leftovers of processes that are gone
/// (`<hex>.<pid>.<n>`, `ingest.<pid>.<n>`, `images.json`'s temp file).
fn clear_tmp(dir: &std::path::Path) -> usize {
    let mut n = 0;
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(m) = e.metadata() else { continue };
        if !m.is_file() {
            continue;
        }
        let pid: Option<i32> = name.split('.').nth(1).and_then(|p| p.parse().ok());
        // SAFETY: kill with signal 0 only checks the process exists.
        let alive = pid.is_some_and(|p| p > 0 && (p as u32 == std::process::id() || unsafe { libc::kill(p, 0) } == 0));
        if !alive && pid.is_some() && std::fs::remove_file(e.path()).is_ok() {
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::meta::{Content, ImageRec, Labels, Lease, Target};

    fn d(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn labels(p: &[(&str, &str)]) -> Labels {
        p.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    fn content(l: Labels) -> Content {
        Content { size: 1, created: 0, updated: 0, labels: l }
    }

    #[test]
    fn images_reach_content_through_labels() {
        let mut s = Space::default();
        s.content.insert(d('a'), content(labels(&[("containerd.io/gc.ref.content.config", &d('b')), ("containerd.io/gc.ref.content.l.0", &d('c'))])));
        s.content.insert(d('b'), content(Labels::new()));
        s.content.insert(d('c'), content(Labels::new()));
        s.content.insert(d('e'), content(Labels::new()));
        s.content.insert(d('f'), content(labels(&[(ROOT, "x")])));
        s.images.insert("img".into(), ImageRec { target: Target { digest: d('a'), ..Default::default() }, ..Default::default() });
        let m = mark(&s, SystemTime::now(), None);
        assert!(m.content.contains(&d('a')) && m.content.contains(&d('b')) && m.content.contains(&d('c')) && m.content.contains(&d('f')));
        assert!(!m.content.contains(&d('e')), "nothing reaches it");
    }

    #[test]
    fn a_reference_added_after_the_copy_keeps_its_snapshot_and_content() {
        // The collector's copy: snapshot "D1" and blob a, nothing refers to them.
        let mut copy = Space::default();
        copy.content.insert(d('a'), content(Labels::new()));
        copy.content.insert(d('z'), content(Labels::new()));
        copy.snapshots.insert("D1".into(), meta::Snapshot { id: "1".repeat(64), ..Default::default() });
        let m = mark(&copy, SystemTime::now(), None);
        let gone = Gone { content: vec![d('a'), d('z')], snapshots: vec![("D1".into(), copy.snapshots["D1"].clone())], ..Default::default() };
        assert!(!m.snapshots.contains("D1"));
        // Meanwhile CreateContainer's lease took D1 and blob a.
        let mut live = copy.clone();
        let mut l = Lease::default();
        l.resources.insert(("snapshots/overlayfs".into(), "D1".into()));
        l.resources.insert(("content".into(), d('a')));
        live.leases.insert("cri-create-x".into(), l);
        let marks = mark(&live, SystemTime::now(), None);
        let done = sweep(&mut live, gone, &marks, &|_| false);
        assert!(live.snapshots.contains_key("D1"), "a snapshot a lease took after the copy was removed");
        assert!(live.content.contains_key(&d('a')));
        assert!(!live.content.contains_key(&d('z')), "what nothing reaches still goes");
        assert_eq!((done.snapshots.len(), done.content.len()), (0, 1));
    }

    #[test]
    fn leases_hold_until_they_expire_and_flat_ones_hold_only_what_they_name() {
        let mut s = Space::default();
        s.content.insert(d('a'), content(labels(&[("containerd.io/gc.ref.content.l.0", &d('b'))])));
        s.content.insert(d('b'), content(Labels::new()));
        let mut l = Lease::default();
        l.resources.insert(("content".into(), d('a')));
        l.resources.insert(("ingests".into(), "ref-1".into()));
        s.leases.insert("live".into(), l.clone());
        let m = mark(&s, SystemTime::now(), None);
        assert!(m.content.contains(&d('b')) && m.ingests.contains("ref-1") && m.leases.contains("live"));
        l.labels.insert(FLAT.into(), "1".into());
        s.leases.insert("live".into(), l.clone());
        let m = mark(&s, SystemTime::now(), None);
        assert!(m.content.contains(&d('a')) && !m.content.contains(&d('b')), "flat");
        l.labels.insert(meta::EXPIRE.into(), "2001-01-01T00:00:00Z".into());
        s.leases.insert("live".into(), l);
        let m = mark(&s, SystemTime::now(), None);
        assert!(m.content.is_empty() && m.leases.is_empty(), "expired");
    }

    #[test]
    fn expired_images_live_on_their_back_reference() {
        let mut s = Space::default();
        let t = |c| Target { digest: d(c), ..Default::default() };
        s.images.insert("main".into(), ImageRec { target: t('a'), ..Default::default() });
        s.images.insert("extra".into(), ImageRec { target: t('b'), labels: labels(&[(meta::EXPIRE, "2001-01-01T00:00:00Z"), (BREF_IMAGE, "main")]), ..Default::default() });
        s.images.insert("orphan".into(), ImageRec { target: t('c'), labels: labels(&[(meta::EXPIRE, "2001-01-01T00:00:00Z"), (BREF_IMAGE, "gone")]), ..Default::default() });
        let m = mark(&s, SystemTime::now(), None);
        assert!(m.images.contains("main") && m.images.contains("extra") && !m.images.contains("orphan"));
    }

    #[test]
    fn tmp_leftovers_of_dead_processes_go() {
        let dir = std::env::temp_dir().join(format!("kiri-gc-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ingest")).unwrap();
        // pid 0x7ffffff0 is not running; ours is.
        std::fs::write(dir.join(format!("{}.2147483632.0", "a".repeat(64))), b"x").unwrap();
        std::fs::write(dir.join("ingest.2147483632.1"), b"x").unwrap();
        std::fs::write(dir.join(format!("{}.{}.0", "b".repeat(64), std::process::id())), b"x").unwrap();
        std::fs::write(dir.join("ingest").join("named"), b"x").unwrap();
        assert_eq!(clear_tmp(&dir), 2);
        assert!(dir.join("ingest/named").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! containerd.services.snapshots.v1.Snapshots: the one Kiri snapshotter
//! (DESIGN.md 2.4, 3.2, 3.3), under every name a client asks for.
//!
//! The table is per namespace (`meta::Space::snapshots`); the bytes are
//! the guest's unpacked layers, shared by every namespace and by Docker.
//! A committed snapshot stands for one layer blob; an active one or a view
//! has Kiri's own random id, which names its writable layer in the guest
//! and its rootfs view on the host. Keys are the client's and are never
//! used in a path.
//!
//! Mounts depend on who asks: a root client on the engine's own kernel
//! (a Linux host) gets the guest's layer directories, mountable; anyone
//! else gets a read-only bind of a rootfs view holding only the image's
//! /etc/passwd and /etc/group, which is all spec generation reads. An
//! unpacker's extraction snapshot gets an empty writable placeholder, as
//! Kiri applies layers itself (`Diff.Apply`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kiri_api_proto::containerd::events as ev;
use kiri_api_proto::containerd::services::snapshots::v1::{
    snapshots_server, CleanupRequest, CommitSnapshotRequest, Info, Kind, ListSnapshotsRequest, ListSnapshotsResponse, MountsRequest, MountsResponse, PrepareSnapshotRequest,
    PrepareSnapshotResponse, RemoveSnapshotRequest, StatSnapshotRequest, StatSnapshotResponse, UpdateSnapshotRequest, UpdateSnapshotResponse, UsageRequest, UsageResponse,
    ViewSnapshotRequest, ViewSnapshotResponse,
};
use kiri_api_proto::containerd::types::Mount;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};

use super::layerfs;
use super::{blocking, lease, required, status, Ctx};
use crate::daemon::events::Event;
use crate::daemon::filter::{Fields, Filter};
use crate::daemon::meta::{self, timestamp, Error, Labels, SnapKind, Snapshot};
use crate::daemon::peer::{Kind as PeerKind, Peer};

/// The names a client may ask for: all are this snapshotter.
pub const NAMES: [&str; 4] = ["overlayfs", "erofs", "native", "kiri"];
/// The name it reports (events, Introspection's first).
pub const NAME: &str = "overlayfs";

pub const LABEL_REF: &str = "containerd.io/snapshot.ref";
pub const LABEL_DIFF_ID: &str = "containerd.io/snapshot/diff-id";
pub const LABEL_PARENT_CHAIN: &str = "containerd.io/snapshot/parent-chain-id";
pub const LABEL_UNCOMPRESSED: &str = "containerd.io/uncompressed";

/// The guest's data directory on a Linux host, where its layers are.
const AGENT_DATA: &str = "/var/lib/kiri";

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

/// A snapshotter name the request may use.
#[allow(clippy::result_large_err)]
pub fn check_name(name: &str) -> Result<(), Status> {
    if name.is_empty() || NAMES.contains(&name) {
        return Ok(());
    }
    if name == "windows" {
        return Err(Status::invalid_argument("Kiri runs Linux containers: pass --snapshotter overlayfs (and --platform linux)"));
    }
    Err(Status::not_found(format!("snapshotter {name:?} not loaded: Kiri's snapshotter is one of {}", NAMES.join(", "))))
}

/// Where rootfs views and extraction placeholders live: beside the socket.
pub fn view_root() -> PathBuf {
    super::socket_path().ok().and_then(|p| p.parent().map(|d| d.join("rootfs-view"))).unwrap_or_else(|| std::env::temp_dir().join("kiri-rootfs-view"))
}

fn view_dir(ns: &str, id: &str) -> PathBuf {
    // Both are checked: a namespace is an identifier, an id is 64 hex.
    view_root().join(ns).join(id)
}

/// Each layer's /etc story, by blob: reading a layer is a full decompress.
fn etc_cache() -> &'static Mutex<HashMap<String, layerfs::EtcLayer>> {
    static C: std::sync::OnceLock<Mutex<HashMap<String, layerfs::EtcLayer>>> = std::sync::OnceLock::new();
    C.get_or_init(Mutex::default)
}

pub fn info(key: &str, s: &Snapshot) -> Info {
    Info {
        name: key.to_owned(),
        parent: s.parent.clone(),
        kind: match s.kind {
            SnapKind::View => Kind::View,
            SnapKind::Active => Kind::Active,
            SnapKind::Committed => Kind::Committed,
        } as i32,
        created_at: Some(timestamp(s.created)),
        updated_at: Some(timestamp(s.updated)),
        labels: s.labels.clone().into_iter().collect(),
    }
}

struct F<'a>(&'a str, &'a Snapshot);

impl Fields for F<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "name" => self.0.to_owned(),
            "parent" => self.1.parent.clone(),
            "kind" => match self.1.kind {
                SnapKind::View => "view",
                SnapKind::Active => "active",
                SnapKind::Committed => "committed",
            }
            .to_owned(),
            "labels" => self.1.labels.get(&path[1..].join("."))?.clone(),
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

fn random_id() -> String {
    crate::daemon::engine::random_hex(32)
}

/// The blobs of a snapshot's committed ancestry, top first (its own layer
/// first if it is committed). Empty layers are skipped.
pub fn layers_of(space: &meta::Space, key: &str) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let mut at = key.to_owned();
    let mut steps = 0;
    while !at.is_empty() {
        let s = space.snapshots.get(&at).ok_or_else(|| Error::NotFound(format!("snapshot {at:?}: not found")))?;
        if let Some(l) = &s.layer {
            out.push(l.clone());
        }
        at = s.parent.clone();
        steps += 1;
        if steps > 1024 {
            return Err(Error::Invalid("snapshot chain too deep".into()));
        }
    }
    Ok(out)
}

/// Finds the blob whose uncompressed tar has `diff_id`: Kiri's index (only
/// verified pairs), else a candidate named by any namespace's
/// `containerd.io/uncompressed` label or a Docker image's config, which is
/// only a claim: it is used once the blob, decompressed here, really has
/// that diffID (review 3 F1/F3).
pub fn find_layer(ctx: &Ctx, diff_id: &str) -> Option<String> {
    find_layer_in(&ctx.meta, &ctx.engine.store, diff_id)
}

fn find_layer_in(meta: &meta::Meta, store: &kiri_image::Store, diff_id: &str) -> Option<String> {
    let present = |d: &str| store.blob_size(d).is_some();
    if let Some(d) = meta.layer_for_diff_id(diff_id).filter(|d| present(d)) {
        return Some(d);
    }
    let verified = |d: &str| present(d) && verified_diff_id(meta, store, d).is_ok_and(|v| v == diff_id);
    let mut tried = std::collections::BTreeSet::new();
    for space in meta.spaces().values() {
        for (digest, c) in &space.content {
            if c.labels.get(LABEL_UNCOMPRESSED).is_some_and(|u| u == diff_id) && tried.insert(digest.clone()) && verified(digest) {
                return Some(digest.clone());
            }
        }
    }
    for image in store.images().unwrap_or_default() {
        let ids = super::moby::diff_ids(store, &image.config_digest);
        if ids.len() != image.layers.len() {
            continue;
        }
        for (l, d) in image.layers.iter().zip(&ids) {
            if d == diff_id && tried.insert(l.digest.clone()) && verified(&l.digest) {
                return Some(l.digest.clone());
            }
        }
    }
    None
}

/// The diffID of a stored blob as Kiri knows it: from the index (which
/// holds only diffIDs Kiri computed), else decompressed and hashed here.
pub fn verified_diff_id(meta: &meta::Meta, store: &kiri_image::Store, digest: &str) -> Result<String, Error> {
    if let Some(d) = meta.diff_id_of(digest) {
        return Ok(d);
    }
    // The store's own check: every frame and member, cached by the blob's
    // stamp, the same diffID the guest verifies an unpacked layer against.
    let _pin = store.pin(digest);
    let d = match store.known_diff_id(digest) {
        Some(d) => d,
        None => store.diff_id(digest).map_err(|e| Error::Invalid(format!("layer {digest}: {e}")))?,
    };
    meta.note_diff_id(digest, &d);
    Ok(d)
}

/// A config's diffID for `digest`, checked against the blob, as
/// containerd's unpacker checks it.
pub fn check_diff_id(meta: &meta::Meta, store: &kiri_image::Store, digest: &str, claimed: &str) -> Result<(), Error> {
    let real = verified_diff_id(meta, store, digest)?;
    if real != claimed {
        return Err(Error::Invalid(format!("layer {digest}: wrong diff id calculated on extraction {real:?}, the image config says {claimed:?}")));
    }
    Ok(())
}

/// The diffID of a blob: from the index, else read on the host.
pub fn diff_id_of(ctx: &Ctx, digest: &str) -> Result<String, Error> {
    verified_diff_id(&ctx.meta, &ctx.engine.store, digest)
}

/// The unpacker's fast path (DESIGN.md 3.2): a `snapshot.ref` target Kiri
/// can tie to a layer it has becomes a committed snapshot at once, and the
/// answer is AlreadyExists. Returns whether it did.
fn fast_path(ctx: &Ctx, ns: &str, parent: &str, labels: &Labels, lease: Option<&str>) -> Result<bool, Error> {
    let Some(target) = labels.get(LABEL_REF) else { return Ok(false) };
    if meta::validate_key(target).is_err() {
        return Ok(false);
    }
    if ctx.meta.read(ns, |s| s.snapshots.get(target).is_some_and(|t| t.kind == SnapKind::Committed)) {
        return Ok(true);
    }
    let Some(diff_id) = labels.get(LABEL_DIFF_ID) else { return Ok(false) };
    let chain_parent = if parent.is_empty() { labels.get(LABEL_PARENT_CHAIN).map(String::as_str).unwrap_or_default() } else { parent };
    // The chainID must be this diffID on that parent, or the claim is false.
    let want = if chain_parent.is_empty() { diff_id.clone() } else { layerfs::chain_next(chain_parent, diff_id) };
    if *target != want {
        return Ok(false);
    }
    // Its parent must be committed here already (parallel unpacks whose
    // lower layers are still on their way take the slow path).
    if !chain_parent.is_empty() && !ctx.meta.read(ns, |s| s.snapshots.get(chain_parent).is_some_and(|p| p.kind == SnapKind::Committed)) {
        return Ok(false);
    }
    let Some(layer) = find_layer(ctx, diff_id) else { return Ok(false) };
    let now = meta::now();
    let snap = Snapshot {
        kind: SnapKind::Committed,
        parent: chain_parent.to_owned(),
        id: random_id(),
        layer: Some(layer),
        diff_id: Some(diff_id.clone()),
        created: now,
        updated: now,
        labels: labels.clone(),
        ..Default::default()
    };
    let target = target.clone();
    let made = ctx.meta.mutate(ns, |s| {
        if s.snapshots.contains_key(&target) {
            return Ok(false);
        }
        if s.snapshots.len() >= meta::MAX_SNAPSHOTS {
            return Err(Error::TooMany(format!("at most {} snapshots in a namespace", meta::MAX_SNAPSHOTS)));
        }
        s.snapshots.insert(target.clone(), snap.clone());
        s.lease_add(lease, &format!("snapshots/{NAME}"), &target)?;
        Ok(true)
    })?;
    if made {
        ctx.engine.bus.publish(&Event::new(ns, "/snapshot/commit", &ev::SnapshotCommit { key: target.clone(), name: target.clone(), snapshotter: NAME.into() }, vec![("key", target.clone()), ("name", target)]));
    }
    Ok(true)
}

/// Prepare (writable) or View: a new active snapshot or view on `parent`.
#[allow(clippy::too_many_arguments)]
pub fn prepare(ctx: &Ctx, ns: &str, key: String, parent: String, labels: Labels, view: bool, lease: Option<&str>, peer: Option<&Peer>) -> Result<Vec<Mount>, Error> {
    meta::validate_key(&key)?;
    meta::validate_labels(&labels)?;
    if !view && fast_path(ctx, ns, &parent, &labels, lease)? {
        return Err(Error::Exists(format!("target snapshot {:?}: already exists", labels.get(LABEL_REF).cloned().unwrap_or_default())));
    }
    let now = meta::now();
    let extract = !view && (labels.contains_key(LABEL_REF) || key.starts_with("extract-"));
    let snap = Snapshot {
        kind: if view { SnapKind::View } else { SnapKind::Active },
        parent: parent.clone(),
        id: random_id(),
        created: now,
        updated: now,
        labels,
        extract,
        ..Default::default()
    };
    ctx.meta.mutate(ns, |s| {
        if s.snapshots.contains_key(&key) {
            return Err(Error::Exists(format!("snapshot {key:?}: already exists")));
        }
        if !parent.is_empty() {
            match s.snapshots.get(&parent) {
                None => return Err(Error::NotFound(format!("parent snapshot {parent:?}: not found"))),
                Some(p) if p.kind != SnapKind::Committed => return Err(Error::Invalid(format!("parent {parent:?} is not a committed snapshot"))),
                Some(_) => {}
            }
        }
        if s.snapshots.len() >= meta::MAX_SNAPSHOTS {
            return Err(Error::TooMany(format!("at most {} snapshots in a namespace", meta::MAX_SNAPSHOTS)));
        }
        s.snapshots.insert(key.clone(), snap.clone());
        s.lease_add(lease, &format!("snapshots/{NAME}"), &key)
    })?;
    ctx.engine.bus.publish(&Event::new(ns, "/snapshot/prepare", &ev::SnapshotPrepare { key: key.clone(), parent: parent.clone(), snapshotter: NAME.into() }, vec![("key", key.clone()), ("parent", parent)]));
    match mounts(ctx, ns, &key, peer) {
        Ok(m) => Ok(m),
        Err(e) => {
            let _ = remove(ctx, ns, &key);
            Err(e)
        }
    }
}

/// Whether this peer gets the guest's own layer directories.
fn same_kernel_root(peer: Option<&Peer>) -> bool {
    cfg!(target_os = "linux") && peer.is_some_and(|p| p.kind == PeerKind::HostSameKernel && p.uid == 0)
}

/// A host path as the peer names it: in WSL a Windows client reaches the
/// distro's files as `\\wsl.localhost\<distro>\…`.
fn peer_path(p: &std::path::Path, peer: Option<&Peer>) -> String {
    let s = p.to_string_lossy().into_owned();
    #[cfg(target_os = "linux")]
    if let (Some(w), Some(PeerKind::HostOtherKernel)) = (crate::daemon::binds::wsl(), peer.map(|p| &p.kind)) {
        return format!(r"\\wsl.localhost\{}{}", w.distro.as_deref().unwrap_or("kiri"), s.replace('/', "\\"));
    }
    let _ = peer;
    s
}

/// The mounts for an active snapshot or view.
pub fn mounts(ctx: &Ctx, ns: &str, key: &str, peer: Option<&Peer>) -> Result<Vec<Mount>, Error> {
    let (snap, layers) = ctx.meta.read(ns, |s| -> Result<_, Error> {
        let snap = s.snapshots.get(key).cloned().ok_or_else(|| Error::NotFound(format!("snapshot {key:?}: not found")))?;
        let layers = if snap.parent.is_empty() { Vec::new() } else { layers_of(s, &snap.parent)? };
        Ok((snap, layers))
    })?;
    if snap.kind == SnapKind::Committed {
        return Err(Error::Precondition(format!("snapshot {key:?} is committed: mount a view or an active snapshot of it")));
    }
    let dir = view_dir(ns, &snap.id);
    if snap.extract {
        layerfs::write_placeholder(&dir)?;
        chown_for(&dir, peer);
        return Ok(vec![Mount { r#type: "bind".into(), source: peer_path(&dir, peer), target: String::new(), options: vec!["rbind".into(), "rw".into()] }]);
    }
    if same_kernel_root(peer) {
        ctx.engine.ensure_layers_of(&layers).map_err(|e| Error::Io(format!("{e:?}")))?;
        let dirs: Vec<String> = layers.iter().filter_map(|d| kiri_image::store::digest_hex(d).ok()).map(|h| format!("{AGENT_DATA}/layers/{h}")).collect();
        return Ok(match dirs.as_slice() {
            [] => {
                layerfs::write_placeholder(&dir)?;
                vec![Mount { r#type: "bind".into(), source: dir.to_string_lossy().into_owned(), target: String::new(), options: vec!["rbind".into(), "ro".into()] }]
            }
            [one] => vec![Mount { r#type: "bind".into(), source: one.clone(), target: String::new(), options: vec!["rbind".into(), "ro".into()] }],
            many => vec![Mount { r#type: "overlay".into(), source: "overlay".into(), target: String::new(), options: vec![format!("lowerdir={}", many.join(":"))] }],
        });
    }
    if !dir.join("etc").join(".kiri-view").exists() {
        let bottom_first: Vec<String> = layers.iter().rev().cloned().collect();
        let stack = etc_stack(ctx, &bottom_first)?;
        let (passwd, group) = layerfs::merge(&stack);
        let _ = layerfs::remove_view(&dir);
        layerfs::write_view(&dir, passwd.as_deref(), group.as_deref())?;
        chown_for(&dir, peer);
    }
    Ok(vec![Mount { r#type: "bind".into(), source: peer_path(&dir, peer), target: String::new(), options: vec!["rbind".into(), "ro".into()] }])
}

/// Each layer's /etc story, bottom first, from the cache or by reading it.
fn etc_stack(ctx: &Ctx, layers: &[String]) -> Result<Vec<layerfs::EtcLayer>, Error> {
    let mut stack = Vec::new();
    let mut budget = layerfs::MAX_IMAGE_ETC_SCAN_BYTES;
    for d in layers {
        let cached = etc_cache().lock().unwrap_or_else(|e| e.into_inner()).get(d).cloned();
        let l = match cached {
            Some(l) => l,
            None => {
                let path = ctx.engine.store.blob_path(d)?;
                let l = layerfs::etc_layer_bounded(&path, &mut budget).map_err(|e| Error::Io(format!("layer {d}: {e}")))?;
                let mut c = etc_cache().lock().unwrap_or_else(|e| e.into_inner());
                if c.len() > 4096 {
                    c.clear();
                }
                c.insert(d.clone(), l.clone());
                l
            }
        };
        stack.push(l);
    }
    Ok(stack)
}

/// Refuses an image whose /etc/passwd or /etc/group is over containerd's
/// 10 MiB cap on user database files, before a container is made from it
/// (the guest would refuse it only at start). `layers`: blob digests,
/// bottom first.
pub fn check_user_db(ctx: &Ctx, layers: &[String]) -> Result<(), Error> {
    match layerfs::oversized_user_db(&etc_stack(ctx, layers)?) {
        Some((file, size)) => Err(Error::Invalid(format!("the image's {file} is {size} bytes: user database files over {} bytes are refused", layerfs::MAX_USER_DB))),
        None => Ok(()),
    }
}

/// Checks the 10 MiB cap on `/etc/passwd` and `/etc/group` and returns their
/// merged bytes across `layers` (bottom first), used by CRI to compute the
/// container's effective `ContainerStatus.User.Linux` (KEP-3619).
pub fn read_user_db(ctx: &Ctx, layers: &[String]) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), Error> {
    let stack = etc_stack(ctx, layers)?;
    if let Some((file, size)) = layerfs::oversized_user_db(&stack) {
        return Err(Error::Invalid(format!(
            "the image's {file} is {size} bytes: user database files over {} bytes are refused",
            layerfs::MAX_USER_DB
        )));
    }
    Ok(layerfs::merge(&stack))
}

/// A view belongs to the peer that asked, so it can read it (a Linux
/// daemon runs as root; a Mac one is the user already).
fn chown_for(dir: &std::path::Path, peer: Option<&Peer>) {
    #[cfg(target_os = "linux")]
    if let Some(p) = peer.filter(|_| unsafe { libc::geteuid() } == 0) {
        // Through descriptors, following no symlink anywhere: the peer
        // can write in a placeholder it owns, and a symlink at `etc` made
        // `lchown(dir/etc/passwd)` give it the host's /etc/passwd.
        use std::os::fd::AsRawFd;
        let Ok(d) = layerfs::open_dir_nofollow(None, dir) else { return };
        // SAFETY: fchown/fchownat on descriptors we hold, NUL-terminated names.
        unsafe { libc::fchown(d.as_raw_fd(), p.uid, p.gid) };
        if let Ok(etc) = layerfs::open_dir_nofollow(Some(&d), std::path::Path::new("etc")) {
            // SAFETY: as above.
            unsafe { libc::fchown(etc.as_raw_fd(), p.uid, p.gid) };
            for f in [c"passwd", c"group", c".kiri-view"] {
                // SAFETY: as above.
                unsafe { libc::fchownat(etc.as_raw_fd(), f.as_ptr(), p.uid, p.gid, libc::AT_SYMLINK_NOFOLLOW) };
            }
        }
        // The directories above it: searchable, nothing more.
        use std::os::unix::fs::PermissionsExt;
        for up in dir.ancestors().skip(1).take(2) {
            let _ = std::fs::set_permissions(up, std::fs::Permissions::from_mode(0o711));
        }
    }
    let _ = (dir, peer);
}

/// Commit: an active snapshot becomes `name`. It must hold a layer Kiri
/// applied, or be untouched (an empty layer); a task's changes cannot be
/// committed yet.
pub fn commit(ctx: &Ctx, ns: &str, name: String, key: &str, parent: String, labels: Labels, lease: Option<&str>) -> Result<(), Error> {
    meta::validate_key(&name)?;
    meta::validate_labels(&labels)?;
    let old_id = ctx.meta.mutate(ns, |s| {
        let a = s.snapshots.get(key).cloned().ok_or_else(|| Error::NotFound(format!("snapshot {key:?}: not found")))?;
        if a.kind != SnapKind::Active {
            return Err(Error::Precondition(format!("snapshot {key:?} is not active")));
        }
        if s.snapshots.contains_key(&name) {
            return Err(Error::Exists(format!("snapshot {name:?}: already exists")));
        }
        let new_parent = if parent.is_empty() { a.parent.clone() } else { parent.clone() };
        if !new_parent.is_empty() && !s.snapshots.get(&new_parent).is_some_and(|p| p.kind == SnapKind::Committed) {
            return Err(Error::NotFound(format!("parent snapshot {new_parent:?}: not found or not committed")));
        }
        let (layer, diff_id) = match (&a.applied, a.used) {
            (Some((l, d)), _) => (Some(l.clone()), Some(d.clone())),
            (None, false) => (None, None),
            (None, true) => return Err(Error::Precondition("committing a container's changes is not supported yet".into())),
        };
        let now = meta::now();
        s.snapshots.remove(key);
        s.snapshots.insert(name.clone(), Snapshot { kind: SnapKind::Committed, parent: new_parent, id: a.id.clone(), layer, diff_id, created: now, updated: now, labels, ..Default::default() });
        s.lease_add(lease, &format!("snapshots/{NAME}"), &name)?;
        Ok(a.id)
    })?;
    let _ = layerfs::remove_view(&view_dir(ns, &old_id));
    ctx.engine.bus.publish(&Event::new(ns, "/snapshot/commit", &ev::SnapshotCommit { key: key.to_owned(), name: name.clone(), snapshotter: NAME.into() }, vec![("key", key.to_owned()), ("name", name)]));
    Ok(())
}

/// Remove: refused while it has children or a task runs on it.
pub fn remove(ctx: &Ctx, ns: &str, key: &str) -> Result<(), Error> {
    let gone = ctx.meta.mutate(ns, |s| {
        let snap = s.snapshots.get(key).cloned().ok_or_else(|| Error::NotFound(format!("snapshot {key:?}: not found")))?;
        if s.snapshots.values().any(|c| c.parent == key) {
            return Err(Error::Precondition(format!("cannot remove snapshot {key:?}: it has children")));
        }
        if super::tasks::live_on(&snap.id) {
            return Err(Error::Precondition(format!("cannot remove snapshot {key:?}: a task is using it")));
        }
        s.snapshots.remove(key);
        Ok(snap)
    })?;
    drop_files(ctx, ns, &gone);
    ctx.engine.bus.publish(&Event::new(ns, "/snapshot/remove", &ev::SnapshotRemove { key: key.to_owned(), snapshotter: NAME.into() }, vec![("key", key.to_owned())]));
    Ok(())
}

/// What a removed snapshot leaves: its view or placeholder on the host and,
/// for an active one a task used, its writable layer in the guest.
pub fn drop_files(ctx: &Ctx, ns: &str, s: &Snapshot) {
    let _ = layerfs::remove_view(&view_dir(ns, &s.id));
    if s.kind == SnapKind::Active && s.used {
        // Piece 3o-3: in node mode, CRI pod container roots live under
        // `/var/lib/kiri/pods/<pod-id>/` and are removed via the pod's keeper,
        // never via the node agent's `Remove`.
        #[cfg(target_os = "linux")]
        if crate::node::node_mode() && ns == crate::daemon::cri::NS {
            return;
        }
        ctx.engine.remove_writable(&s.id);
    }
}

/// Removes view directories no snapshot has (after a collection or a
/// crash). Directories of namespaces with none at all go too.
pub fn sweep_views(ctx: &Ctx) {
    let root = view_root();
    let Ok(dirs) = std::fs::read_dir(&root) else { return };
    let spaces = ctx.meta.spaces();
    for d in dirs.flatten() {
        let ns = d.file_name().to_string_lossy().into_owned();
        let ids: std::collections::BTreeSet<String> = spaces.get(&ns).map(|s| s.snapshots.values().map(|n| n.id.clone()).collect()).unwrap_or_default();
        let Ok(views) = std::fs::read_dir(d.path()) else { continue };
        let mut left = 0;
        for v in views.flatten() {
            let name = v.file_name().to_string_lossy().into_owned();
            if ids.contains(&name) {
                left += 1;
            } else {
                let _ = layerfs::remove_view(&v.path());
            }
        }
        if left == 0 {
            let _ = std::fs::remove_dir(d.path());
        }
    }
}

fn update(ctx: &Ctx, ns: &str, given: Info, paths: Vec<String>) -> Result<Info, Error> {
    let key = given.name.clone();
    let labels: Labels = given.labels.into_iter().collect();
    ctx.meta.mutate(ns, |s| {
        let snap = s.snapshots.get_mut(&key).ok_or_else(|| Error::NotFound(format!("snapshot {key:?}: not found")))?;
        snap.labels = meta::apply_labels(&snap.labels, &labels, &paths, &mut |p| Err(Error::Invalid(format!("cannot update {p:?} field on snapshot {key:?}"))))?;
        snap.updated = meta::now();
        Ok(info(&key, snap))
    })
}

#[allow(clippy::result_large_err)]
fn peer_of<T>(req: &Request<T>) -> Option<Peer> {
    req.extensions().get::<Peer>().cloned()
}

#[tonic::async_trait]
impl snapshots_server::Snapshots for Service {
    async fn prepare(&self, req: Request<PrepareSnapshotRequest>) -> Result<Response<PrepareSnapshotResponse>, Status> {
        let ns = required(&req)?;
        let (lease, peer) = (lease(&req), peer_of(&req));
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let ctx = self.0.clone();
        let mounts = blocking(move || prepare(&ctx, &ns, r.key, r.parent, r.labels.into_iter().collect(), false, lease.as_deref(), peer.as_ref())).await?.map_err(status)?;
        Ok(Response::new(PrepareSnapshotResponse { mounts }))
    }

    async fn view(&self, req: Request<ViewSnapshotRequest>) -> Result<Response<ViewSnapshotResponse>, Status> {
        let ns = required(&req)?;
        let (lease, peer) = (lease(&req), peer_of(&req));
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let ctx = self.0.clone();
        let mounts = blocking(move || prepare(&ctx, &ns, r.key, r.parent, r.labels.into_iter().collect(), true, lease.as_deref(), peer.as_ref())).await?.map_err(status)?;
        Ok(Response::new(ViewSnapshotResponse { mounts }))
    }

    async fn mounts(&self, req: Request<MountsRequest>) -> Result<Response<MountsResponse>, Status> {
        let ns = required(&req)?;
        let peer = peer_of(&req);
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let ctx = self.0.clone();
        let mounts = blocking(move || mounts(&ctx, &ns, &r.key, peer.as_ref())).await?.map_err(status)?;
        Ok(Response::new(MountsResponse { mounts }))
    }

    async fn commit(&self, req: Request<CommitSnapshotRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let lease = lease(&req);
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let ctx = self.0.clone();
        blocking(move || commit(&ctx, &ns, r.name, &r.key, r.parent, r.labels.into_iter().collect(), lease.as_deref())).await?.map_err(status)?;
        Ok(Response::new(()))
    }

    async fn remove(&self, req: Request<RemoveSnapshotRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let ctx = self.0.clone();
        blocking(move || remove(&ctx, &ns, &r.key)).await?.map_err(status)?;
        Ok(Response::new(()))
    }

    async fn stat(&self, req: Request<StatSnapshotRequest>) -> Result<Response<StatSnapshotResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let found = self.0.meta.read(&ns, |s| s.snapshots.get(&r.key).map(|n| info(&r.key, n)));
        let info = found.ok_or_else(|| Status::not_found(format!("snapshot {:?}: not found", r.key)))?;
        Ok(Response::new(StatSnapshotResponse { info: Some(info) }))
    }

    async fn update(&self, req: Request<UpdateSnapshotRequest>) -> Result<Response<UpdateSnapshotResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let given = r.info.ok_or_else(|| Status::invalid_argument("info is required"))?;
        let paths = r.update_mask.map(|m| m.paths).unwrap_or_default();
        let ctx = self.0.clone();
        let info = blocking(move || update(&ctx, &ns, given, paths)).await?.map_err(status)?;
        Ok(Response::new(UpdateSnapshotResponse { info: Some(info) }))
    }

    async fn list(&self, req: Request<ListSnapshotsRequest>) -> Result<Response<BoxStream<ListSnapshotsResponse>>, Status> {
        let ns = required(&req)?;
        check_name(&req.get_ref().snapshotter)?;
        let filters = req.into_inner().filters;
        let ctx = self.0.clone();
        // Matched off the gRPC thread and outside the metadata lock.
        let all: Vec<Info> = blocking(move || -> Result<Vec<Info>, Status> {
            let filter = Filter::parse_all(&filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
            let snaps: Vec<(String, meta::Snapshot)> = ctx.meta.read(&ns, |s| s.snapshots.iter().map(|(k, n)| (k.clone(), n.clone())).collect());
            Ok(snaps.iter().filter(|(k, n)| filter.matches(&F(k, n))).map(|(k, n)| info(k, n)).collect())
        })
        .await??;
        // Batches small enough for any message limit.
        let batches: Vec<Result<ListSnapshotsResponse, Status>> = all.chunks(256).map(|c| Ok(ListSnapshotsResponse { info: c.to_vec() })).collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(batches))))
    }

    async fn usage(&self, req: Request<UsageRequest>) -> Result<Response<UsageResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        check_name(&r.snapshotter)?;
        let found = self.0.meta.read(&ns, |s| s.snapshots.get(&r.key).cloned());
        let snap = found.ok_or_else(|| Status::not_found(format!("snapshot {:?}: not found", r.key)))?;
        // A committed layer's size is its blob's until the guest reports more.
        let size = snap.layer.as_deref().and_then(|d| self.0.engine.store.blob_size(d)).unwrap_or(0) as i64;
        Ok(Response::new(UsageResponse { size, inodes: 0 }))
    }

    async fn cleanup(&self, req: Request<CleanupRequest>) -> Result<Response<()>, Status> {
        required(&req)?;
        check_name(&req.get_ref().snapshotter)?;
        let ctx = self.0.clone();
        blocking(move || sweep_views(&ctx)).await?;
        Ok(Response::new(()))
    }
}

/// After a pull or import with unpack: the image's whole chain committed
/// in `ns` from layers Kiri has, and the config labelled for the collector
/// (`containerd.io/gc.ref.snapshot.<name>`). `layers` bottom first, as
/// (blob, diffID).
pub fn unpack_chain(ctx: &Ctx, ns: &str, layers: &[(String, String)], lease: Option<&str>) -> Result<String, Error> {
    let mut parent = String::new();
    let mut chain = String::new();
    for (digest, diff_id) in layers {
        chain = if chain.is_empty() { diff_id.clone() } else { layerfs::chain_next(&chain, diff_id) };
        // The config's diffID is a claim: one image must not name another's
        // chain with its own layer (review 3 F1).
        check_diff_id(&ctx.meta, &ctx.engine.store, digest, diff_id)?;
        let known = |l: &Option<String>| l.as_deref().is_some_and(|l| l != digest && ctx.meta.diff_id_of(l).is_some_and(|v| v != *diff_id));
        let (key, p) = (chain.clone(), parent.clone());
        let now = meta::now();
        let snap = Snapshot {
            kind: SnapKind::Committed,
            parent: p,
            id: random_id(),
            layer: Some(digest.clone()),
            diff_id: Some(diff_id.clone()),
            created: now,
            updated: now,
            ..Default::default()
        };
        let made = ctx.meta.mutate(ns, |s| {
            if let Some(n) = s.snapshots.get(&key).filter(|n| n.kind == SnapKind::Committed) {
                // Reused only if it is what the chainID says.
                if n.parent != snap.parent || n.diff_id.as_ref().is_some_and(|d| d != diff_id) || known(&n.layer) {
                    return Err(Error::Invalid(format!("snapshot {key:?} holds a different layer than its chainID says")));
                }
                s.lease_add(lease, &format!("snapshots/{NAME}"), &key)?;
                return Ok(false);
            }
            if s.snapshots.contains_key(&key) {
                return Err(Error::Exists(format!("snapshot {key:?} exists and is not committed")));
            }
            if s.snapshots.len() >= meta::MAX_SNAPSHOTS {
                return Err(Error::TooMany(format!("at most {} snapshots in a namespace", meta::MAX_SNAPSHOTS)));
            }
            s.snapshots.insert(key.clone(), snap.clone());
            s.lease_add(lease, &format!("snapshots/{NAME}"), &key)?;
            Ok(true)
        })?;
        if made {
            ctx.engine.bus.publish(&Event::new(ns, "/snapshot/commit", &ev::SnapshotCommit { key: key.clone(), name: key.clone(), snapshotter: NAME.into() }, vec![("key", key.clone()), ("name", key.clone())]));
        }
        parent = key;
    }
    Ok(chain)
}

/// An image's layers paired with its diffIDs (bottom first), all present.
pub fn image_layers(ctx: &Ctx, image: &kiri_image::Image) -> Result<Vec<(String, String)>, Error> {
    let ids = super::moby::diff_ids(&ctx.engine.store, &image.config_digest);
    if ids.len() != image.layers.len() {
        return Err(Error::Invalid(format!("image {}: {} layers but {} diff_ids", image.name, image.layers.len(), ids.len())));
    }
    Ok(image.layers.iter().map(|l| l.digest.clone()).zip(ids).collect())
}

/// Whether a `snapshots/<name>` lease resource or a
/// `containerd.io/gc.ref.snapshot.<name>` label names this snapshotter.
pub fn is_ours(name: &str) -> bool {
    NAMES.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_never_names_the_layer_for_a_diff_id() {
        // Review 3 F3 / review 1 M1: a client's `containerd.io/uncompressed`
        // label, in any namespace, put its blob in the shared index.
        let d = std::env::temp_dir().join(format!("kiri-snap-label-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let store = kiri_image::Store::open(&d).unwrap();
        let meta = meta::Meta::in_memory();
        let real = store.put_blob(b"the real base layer").unwrap();
        let evil = store.put_blob(b"the attacker's layer").unwrap();
        // Uncompressed blobs: a blob's diffID is its own digest.
        let target = real.clone();
        meta.mutate("evil", |s| {
            let labels: Labels = [(LABEL_UNCOMPRESSED.to_owned(), target.clone())].into_iter().collect();
            s.content.insert(evil.clone(), meta::Content { size: 20, created: 0, updated: 0, labels });
            Ok(())
        })
        .unwrap();
        assert_ne!(find_layer_in(&meta, &store, &target), Some(evil.clone()), "a label chose the layer");
        assert_ne!(meta.layer_for_diff_id(&target), Some(evil.clone()), "a label went into the index");
        assert_eq!(meta.diff_id_of(&evil), Some(evil.clone()), "only the diffID Kiri computed is indexed");
        // A claim that is true is still found, and verified into the index.
        meta.mutate("evil", |s| {
            let labels: Labels = [(LABEL_UNCOMPRESSED.to_owned(), real.clone())].into_iter().collect();
            s.content.insert(real.clone(), meta::Content { size: 19, created: 0, updated: 0, labels });
            Ok(())
        })
        .unwrap();
        assert_eq!(find_layer_in(&meta, &store, &target), Some(real.clone()));
        assert_eq!(meta.layer_for_diff_id(&target), Some(real.clone()));
        // Review 3 F1: a config pairing a blob with another layer's diffID.
        assert!(check_diff_id(&meta, &store, &evil, &real).is_err(), "a lying config diffID was accepted");
        assert!(check_diff_id(&meta, &store, &evil, &evil).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }
}

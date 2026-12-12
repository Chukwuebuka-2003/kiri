//! Docker's images as containerd's namespace `moby` sees them
//! (DESIGN.md 3.7): a view over `images.json` and the blob store, so
//! `ctr -n moby images ls` lists what `docker images` lists and
//! `ctr -n moby content ls` the blobs those images are made of, with the
//! labels a containerd pull would have written (`gc.ref.content.*`,
//! `containerd.io/uncompressed`, `containerd.io/distribution.source.*`).
//!
//! Labels a client sets on a `moby` image or blob are kept in the metadata
//! store's `moby` namespace and laid over the view. Images created or
//! deleted in `moby` through containerd are Docker's own: they are written
//! to (and removed from) `images.json`.

use std::collections::BTreeMap;

use kiri_image::oci::{self, Manifest};
use kiri_image::{Image, Reference, Store};

use crate::daemon::meta::{Content, ImageRec, Labels, Nanos, Target};

/// containerd's name for a Docker image: `alpine:3.21` →
/// `docker.io/library/alpine:3.21`. An untagged image (named by its id)
/// is `moby-dangling@<id>`, as dockerd's containerd store names them.
pub fn full_name(short: &str) -> String {
    if short.starts_with("sha256:") {
        return format!("moby-dangling@{short}");
    }
    Reference::parse(short).map(|r| r.full()).unwrap_or_else(|_| short.to_owned())
}

/// Docker's name for a containerd one: the reverse of [`full_name`].
pub fn short_name(full: &str) -> String {
    if let Some(id) = full.strip_prefix("moby-dangling@") {
        return id.to_owned();
    }
    Reference::parse(full).map(|r| r.short()).unwrap_or_else(|_| full.to_owned())
}

fn secs(s: u64) -> Nanos {
    s.saturating_mul(1_000_000_000)
}

/// What a Docker image's containerd record points at: its index if that is
/// stored, else its manifest (one written for it when it has none:
/// [`oci::manifest_digest`]). A manifest not stored yet (an image pulled
/// before manifests were kept, until it is fetched again) is still named,
/// with size 0: `ctr images check` then says it is incomplete, as it is.
pub fn target(store: &Store, i: &Image) -> Target {
    let manifest = oci::manifest_digest(store, i).unwrap_or_else(|_| i.digest.clone());
    let pick = |d: &str| store.blob_size(d).map(|size| (d.to_owned(), size));
    let (digest, size) = i.index_digest.as_deref().and_then(pick).or_else(|| pick(&manifest)).unwrap_or((manifest.clone(), 0));
    let media_type = oci::media_type_of(store, &digest).unwrap_or_else(|_| oci::OCI_MANIFEST.to_owned());
    Target { media_type, digest, size: size as i64, annotations: Labels::new() }
}

/// Docker's images, by containerd name.
pub fn images(store: &Store) -> BTreeMap<String, ImageRec> {
    let mut out = BTreeMap::new();
    for i in store.images().unwrap_or_default() {
        let t = secs(i.pulled_at);
        out.insert(full_name(&i.name), ImageRec { target: target(store, &i), created: t, updated: t, labels: Labels::new() });
    }
    out
}

/// The Docker image a `moby` name stands for.
pub fn image(store: &Store, name: &str) -> Option<Image> {
    let short = short_name(name);
    store.images().ok()?.into_iter().find(|i| i.name == short)
}

fn mtime(store: &Store, digest: &str) -> Nanos {
    store
        .blob_path(digest)
        .ok()
        .and_then(|p| std::fs::metadata(p).ok())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos() as u64)
}

/// The blobs of Docker's images, with the labels containerd would give them.
pub fn content(store: &Store) -> BTreeMap<String, Content> {
    let mut out: BTreeMap<String, Content> = BTreeMap::new();
    let add = |out: &mut BTreeMap<String, Content>, digest: &str, labels: Labels| {
        let Some(size) = store.blob_size(digest) else { return };
        let t = mtime(store, digest);
        let e = out.entry(digest.to_owned()).or_insert_with(|| Content { size: size as i64, created: t, updated: t, labels: Labels::new() });
        e.labels.extend(labels);
    };
    for i in store.images().unwrap_or_default() {
        let source = Reference::parse(&i.name).ok().filter(|_| !i.name.starts_with("sha256:")).map(|r| (format!("containerd.io/distribution.source.{}", r.registry), r.repository.clone()));
        let src = || source.iter().cloned().collect::<Labels>();
        // The index: its children that are here.
        if let Some(idx) = &i.index_digest
            && let Ok(m) = store.read_manifest(idx).and_then(|b| Manifest::parse(&b))
        {
            let mut l = src();
            for (n, c) in m.manifests.iter().enumerate() {
                if store.blob_size(&c.digest).is_some() {
                    l.insert(format!("containerd.io/gc.ref.content.m.{n}"), c.digest.clone());
                }
            }
            add(&mut out, idx, l);
        }
        let mut l = src();
        l.insert("containerd.io/gc.ref.content.config".into(), i.config_digest.clone());
        for (n, layer) in i.layers.iter().enumerate() {
            l.insert(format!("containerd.io/gc.ref.content.l.{n}"), layer.digest.clone());
        }
        add(&mut out, &oci::manifest_digest(store, &i).unwrap_or_else(|_| i.digest.clone()), l);
        add(&mut out, &i.config_digest, src());
        let diff_ids = diff_ids(store, &i.config_digest);
        for (n, layer) in i.layers.iter().enumerate() {
            let mut l = src();
            if let Some(d) = diff_ids.get(n) {
                l.insert("containerd.io/uncompressed".into(), d.clone());
            }
            add(&mut out, &layer.digest, l);
        }
    }
    out
}

/// An image config's `rootfs.diff_ids`.
pub fn diff_ids(store: &Store, config: &str) -> Vec<String> {
    let Ok(b) = store.read_config(config) else { return Vec::new() };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) else { return Vec::new() };
    v["rootfs"]["diff_ids"].as_array().map(|a| a.iter().filter_map(|d| d.as_str()).map(str::to_owned).collect()).unwrap_or_default()
}

/// The Docker image record for `target` (a manifest, or an index from
/// which the engine's platform is picked), all of it in the store.
pub fn image_for(store: &Store, name: &str, target: &Target) -> std::io::Result<Image> {
    let short = short_name(name);
    let m = Manifest::parse(&store.read_manifest(&target.digest)?)?;
    if !m.is_index() {
        return oci::image_from_manifest(store, short, &target.digest, None);
    }
    let host = kiri_image::Platform::host_linux();
    let child = m
        .manifests
        .iter()
        .find(|c| c.platform.as_ref().is_some_and(|p| oci::platform_matches(p, &host.os, &host.architecture)) && store.blob_size(&c.digest).is_some())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("{}: no {host} manifest in the store", target.digest)))?;
    oci::image_from_manifest(store, short, &child.digest, Some(target.digest.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_both_ways() {
        assert_eq!(full_name("alpine:3.21"), "docker.io/library/alpine:3.21");
        assert_eq!(full_name("ghcr.io/o/r:1"), "ghcr.io/o/r:1");
        let id = format!("sha256:{}", "a".repeat(64));
        assert_eq!(full_name(&id), format!("moby-dangling@{id}"));
        for s in ["alpine:3.21", "bitnami/redis:7", "ghcr.io/o/r:1", id.as_str()] {
            assert_eq!(short_name(&full_name(s)), s);
        }
    }
}

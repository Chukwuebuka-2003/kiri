//! The CRI ImageService, over namespace `k8s.io` (DESIGN.md 8.2).
//!
//! A pull stores what containerd's CRI plugin stores: three image records
//! for one image, by tag (`docker.io/library/busybox:latest`), by repo
//! digest (`docker.io/library/busybox@sha256:<manifest or index>`) and by
//! id (`sha256:<config>`), all labelled `io.cri-containerd.image=managed`.
//! The CRI's image is the config: `image_ref` and `id` are its digest, and
//! the records sharing one are listed as one image with their tags and
//! digests. Blobs are the same files Docker's images use (DESIGN.md 7).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use kiri_api_proto::runtime::v1::{
    image_service_server, AuthConfig, FilesystemIdentifier, FilesystemUsage, Image, ImageFilter, ImageFsInfoRequest, ImageFsInfoResponse, ImageSpec, ImageStatusRequest, ImageStatusResponse, Int64Value,
    ListImagesRequest, ListImagesResponse, PullImageRequest, PullImageResponse, RemoveImageRequest, RemoveImageResponse, StreamImagesRequest, StreamImagesResponse, UInt64Value,
};
use kiri_image::Reference;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};

use crate::daemon::containerd::transfer::{self, Asker, Progress};
use crate::daemon::containerd::{blocking, images, status, Ctx};
use crate::daemon::meta::{ImageRec, Labels};

/// The CRI's namespace, as containerd's.
pub const NS: &str = "k8s.io";
const MANAGED: (&str, &str) = ("io.cri-containerd.image", "managed");

#[derive(Debug)]
pub struct Images(pub Arc<Ctx>);

/// One CRI image: a config digest, and the records naming it.
#[derive(Debug, Clone)]
pub(super) struct Found {
    pub id: String,
    pub names: Vec<String>,
    pub image: kiri_image::Image,
    /// The digests the records point at (an index or a manifest).
    pub targets: Vec<String>,
}

/// Every image in `k8s.io`, grouped by config.
fn grouped(ctx: &Ctx) -> BTreeMap<String, Found> {
    let mut out: BTreeMap<String, Found> = BTreeMap::new();
    for (name, rec) in images::all(ctx, NS) {
        let Some(image) = resolve(ctx, &name, &rec) else { continue };
        let id = image.config_digest.clone();
        let f = out.entry(id.clone()).or_insert_with(|| Found { id, names: Vec::new(), image, targets: Vec::new() });
        f.names.push(name);
        if !f.targets.contains(&rec.target.digest) {
            f.targets.push(rec.target.digest.clone());
        }
    }
    out
}

/// The platform image a record's target names, if all of it is stored.
fn resolve(ctx: &Ctx, name: &str, rec: &ImageRec) -> Option<kiri_image::Image> {
    crate::daemon::containerd::moby::image_for(&ctx.engine.store, name, &rec.target).ok()
}

/// The image `spec` names: a tag, a repo digest, an id or an id's prefix.
pub(super) fn find(ctx: &Ctx, spec: &str) -> Option<Found> {
    let all = grouped(ctx);
    let full = Reference::parse(spec).ok().map(|r| r.full());
    if let Some(f) = all.values().find(|f| f.names.iter().any(|n| n == spec || Some(n) == full.as_ref())) {
        return Some(f.clone());
    }
    let hex = spec.strip_prefix("sha256:").unwrap_or(spec);
    if hex.len() >= 3 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut hits = all.values().filter(|f| f.id.trim_start_matches("sha256:").starts_with(hex));
        if let (Some(f), None) = (hits.next(), hits.next()) {
            return Some(f.clone());
        }
    }
    None
}

/// The image's user, as the CRI reports it: a valid Linux numeric uid
/// (`0..u32::MAX`, ASCII digits only), or a name. Signed values (`-1`, `+1000`)
/// and out-of-range numbers (`u32::MAX`, `> u32::MAX`) are never reported as a
/// numeric uid so kubelet's `runAsNonRoot` cannot treat them as verified non-root
/// IDs (CVE-2024-40635 / CVE-2026-46680).
fn user(u: &str) -> (Option<Int64Value>, String) {
    let first = u.split(':').next().unwrap_or_default();
    if first.is_empty() {
        return (None, String::new());
    }
    if first.bytes().all(|b| b.is_ascii_digit())
        && let Ok(uid) = first.parse::<u32>()
        && uid < u32::MAX
    {
        return (Some(Int64Value { value: i64::from(uid) }), String::new());
    }
    (None, first.to_owned())
}

fn to_pb(f: &Found) -> Image {
    let (mut tags, mut digests) = (Vec::new(), Vec::new());
    for n in &f.names {
        if n.starts_with("sha256:") {
            continue;
        }
        // `repo:tag@digest` is the tag `repo:tag` and the digest
        // `repo@digest`, as containerd's CRI shows it.
        let (left, digest) = match n.split_once('@') {
            Some((l, d)) => (l, Some(d)),
            None => (n.as_str(), None),
        };
        let repo = match left.rsplit_once(':') {
            Some((r, t)) if !t.contains('/') => {
                tags.push(left.to_owned());
                r
            }
            _ => left,
        };
        if let Some(d) = digest {
            digests.push(format!("{repo}@{d}"));
        } else {
            // A tag's repo digest: what its record points at.
            for t in &f.targets {
                digests.push(format!("{repo}@{t}"));
            }
        }
    }
    tags.sort();
    tags.dedup();
    digests.sort();
    digests.dedup();
    let (uid, username) = user(&f.image.config.user);
    Image {
        id: f.id.clone(),
        repo_tags: tags,
        repo_digests: digests,
        size: f.image.size,
        uid,
        username,
        spec: Some(ImageSpec { image: f.id.clone(), ..Default::default() }),
        pinned: false,
    }
}

/// ListImages' list: the image the filter names, or every one.
fn list(ctx: &Ctx, f: Option<ImageFilter>) -> Vec<Image> {
    match f.and_then(|f| f.image).map(|i| i.image).filter(|i| !i.is_empty()) {
        Some(w) => find(ctx, &w).iter().map(to_pb).collect(),
        None => grouped(ctx).values().map(to_pb).collect(),
    }
}

fn credentials(a: AuthConfig) -> Option<kiri_image::Credentials> {
    let c = kiri_image::Credentials {
        username: a.username,
        password: a.password,
        auth: a.auth,
        server_address: a.server_address,
        identity_token: a.identity_token,
        registry_token: a.registry_token,
    };
    (!c.username.is_empty() || !c.auth.is_empty() || !c.identity_token.is_empty() || !c.registry_token.is_empty()).then_some(c)
}

fn spec_of(s: Option<ImageSpec>) -> Result<String, Status> {
    s.map(|s| s.image).filter(|i| !i.is_empty()).ok_or_else(|| Status::invalid_argument("image is missing"))
}

#[tonic::async_trait]
impl image_service_server::ImageService for Images {
    async fn list_images(&self, req: Request<ListImagesRequest>) -> Result<Response<ListImagesResponse>, Status> {
        let f = req.into_inner().filter;
        let ctx = self.0.clone();
        let images = blocking(move || list(&ctx, f)).await?;
        Ok(Response::new(ListImagesResponse { images }))
    }

    async fn stream_images(&self, req: Request<StreamImagesRequest>) -> Result<Response<BoxStream<StreamImagesResponse>>, Status> {
        let f = req.into_inner().filter;
        let ctx = self.0.clone();
        let images = blocking(move || list(&ctx, f)).await?;
        Ok(Response::new(super::chunked(images, |images| StreamImagesResponse { images })))
    }

    /// A missing image is no error: `image` is left out.
    async fn image_status(&self, req: Request<ImageStatusRequest>) -> Result<Response<ImageStatusResponse>, Status> {
        let r = req.into_inner();
        let spec = spec_of(r.image)?;
        let ctx = self.0.clone();
        let (image, info) = blocking(move || {
            let Some(f) = find(&ctx, &spec) else { return (None, Default::default()) };
            let mut info = std::collections::HashMap::new();
            if r.verbose {
                let config = ctx.engine.store.read_manifest(&f.id).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
                let v = serde_json::json!({"imageSpec": config, "chainID": f.image.layers.last().map(|l| l.digest.clone()), "names": f.names});
                info.insert("info".to_owned(), v.to_string());
            }
            (Some(to_pb(&f)), info)
        })
        .await?;
        Ok(Response::new(ImageStatusResponse { image, info }))
    }

    async fn pull_image(&self, req: Request<PullImageRequest>) -> Result<Response<PullImageResponse>, Status> {
        let r = req.into_inner();
        let spec = spec_of(r.image)?;
        let reference = Reference::parse(&spec).map_err(|e| Status::invalid_argument(format!("image {spec:?}: {e}")))?;
        let creds = r.auth.and_then(credentials);
        let ctx = self.0.clone();
        let cancel = kiri_image::Cancel::new();
        let _cancel = transfer::CancelOnDrop(cancel.clone());
        let id = blocking(move || -> Result<String, Status> {
            let labels: Labels = [(MANAGED.0.to_owned(), MANAGED.1.to_owned())].into();
            // Under a lease until the image records hold the content, as
            // containerd's CRI does: a collection in between would remove
            // the new content records, and the blobs after them.
            let lease = super::containers::TempLease::new(&ctx, format!("cri-pull-{}", crate::daemon::engine::random_hex(8)))?;
            let p = transfer::Pull { reference: reference.clone(), platform: kiri_image::Platform::host_linux(), credentials: creds, names: vec![reference.full()], labels: labels.clone(), lease: Some(lease.0.clone()), cancel };
            let (image, target) = transfer::pull(&ctx, NS, &p, &Progress::default(), &Asker::default())?;
            // The repo digest and the id, as containerd's CRI names them.
            for n in [format!("{}@{}", reference.name(), target.digest), image.config_digest.clone()] {
                if n != reference.full() {
                    images::put(&ctx, NS, &n, target.clone(), labels.clone(), None, true).map_err(status)?;
                }
            }
            Ok(image.config_digest)
        })
        .await??;
        Ok(Response::new(PullImageResponse { image_ref: id }))
    }

    /// Removes every name of the image; removing one that is gone is fine.
    async fn remove_image(&self, req: Request<RemoveImageRequest>) -> Result<Response<RemoveImageResponse>, Status> {
        let spec = spec_of(req.into_inner().image)?;
        let ctx = self.0.clone();
        let removed = blocking(move || -> Result<bool, Status> {
            let Some(f) = find(&ctx, &spec) else { return Ok(false) };
            // Every record of the image: also those whose names do not
            // resolve on their own (an import's `import-…@sha256:…`).
            let mut names = f.names.clone();
            for (n, rec) in images::all(&ctx, NS) {
                if f.targets.contains(&rec.target.digest) && !names.contains(&n) {
                    names.push(n);
                }
            }
            for n in &names {
                match images::delete(&ctx, NS, n, None) {
                    Ok(()) | Err(crate::daemon::meta::Error::NotFound(_)) => {}
                    Err(e) => return Err(status(e)),
                }
            }
            Ok(true)
        })
        .await??;
        if removed {
            images::collect(&self.0, true).await?;
        }
        Ok(Response::new(RemoveImageResponse {}))
    }

    /// Where images are kept and how much they use: the host's blob store
    /// (compressed layers and configs, shared with Docker). The unpacked
    /// layers and containers' writable layers are on the engine's data disk;
    /// reporting it needs the agent, and comes with CRI containers.
    async fn image_fs_info(&self, _: Request<ImageFsInfoRequest>) -> Result<Response<ImageFsInfoResponse>, Status> {
        let root = self.0.engine.store.root().to_path_buf();
        let (bytes, inodes) = tokio::task::spawn_blocking(move || usage(&root.join("blobs"))).await.map_err(|e| Status::internal(e.to_string()))?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as i64;
        let fs = FilesystemUsage {
            timestamp: now,
            fs_id: Some(FilesystemIdentifier { mountpoint: self.0.engine.store.root().join("blobs").display().to_string() }),
            used_bytes: Some(UInt64Value { value: bytes }),
            inodes_used: Some(UInt64Value { value: inodes }),
        };
        Ok(Response::new(ImageFsInfoResponse { image_filesystems: vec![fs], container_filesystems: Vec::new() }))
    }
}

/// Bytes on disk and files under `dir`, not following links.
fn usage(dir: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let (mut bytes, mut inodes) = (0, 0);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            let Ok(m) = e.metadata() else { continue };
            inodes += 1;
            bytes += m.blocks() * 512;
            if m.is_dir() {
                stack.push(e.path());
            }
        }
    }
    (bytes, inodes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn users_as_the_cri_reports_them() {
        assert_eq!(super::user(""), (None, String::new()));
        assert_eq!(super::user("0").0.map(|u| u.value), Some(0));
        assert_eq!(super::user("1002").0.map(|u| u.value), Some(1002));
        assert_eq!(super::user("1002:1002").0.map(|u| u.value), Some(1002));
        assert_eq!(super::user("www-data:staff"), (None, "www-data".to_owned()));
        // Signed and out-of-range numeric strings must never be reported as a
        // verified non-root numeric uid (CVE-2024-40635 / CVE-2026-46680).
        for bad in ["-1", "+0", "+1000", "4294967295", "4294967296", "99999999999999999999"] {
            assert_eq!(super::user(bad), (None, bad.to_owned()), "user {bad:?} must not parse as numeric uid");
        }
    }

    #[test]
    fn usage_counts_files_and_blocks() {
        let dir = std::env::temp_dir().join(format!("kiri-imagefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sha256")).unwrap();
        std::fs::write(dir.join("sha256/a"), vec![1u8; 10_000]).unwrap();
        let (bytes, inodes) = super::usage(&dir);
        assert_eq!(inodes, 2);
        assert!(bytes >= 10_000);
        assert_eq!(super::usage(&dir.join("missing")), (0, 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

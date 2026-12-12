//! containerd.services.transfer.v1.Transfer: the daemon pulls, pushes,
//! imports, exports and tags (DESIGN.md 2.7, section 4). What `ctr images
//! pull`, `ctr images import`/`export` and `ctr transfer` use by default.
//!
//! | source → destination | |
//! |---|---|
//! | `OCIRegistry` → `ImageStore` | pull, with kiri-image's client |
//! | `ImageStore` → `OCIRegistry` | push |
//! | `ImageImportStream` → `ImageStore` | import an OCI layout or Docker archive |
//! | `ImageStore` → `ImageExportStream` | export as an OCI layout (+ Docker `manifest.json`) |
//! | `ImageStore` → `ImageStore` | tag |
//!
//! Progress, credentials and archive bytes travel over streams the client
//! opened first (streaming.rs). Credentials are asked for only when the
//! registry refuses an anonymous pull. A pull into `moby` is a Docker pull
//! (`docker images` lists it); into any other namespace it records the
//! blobs and the image there, with the labels a containerd pull writes.
//! Blobs are stored once whatever the namespace (DESIGN.md 7).

use std::sync::Arc;
use std::time::Duration;

use kiri_api_proto::containerd::services::transfer::v1::{transfer_server, TransferRequest};
use kiri_api_proto::containerd::types::transfer::{self as tt, AuthType, ImageExportStream, ImageImportStream, ImageStore, OciRegistry};
use kiri_api_proto::containerd::types::Descriptor;
use kiri_image::oci::{self, Manifest};
use kiri_image::{Credentials, Reference};
use prost_types::Any;
use tonic::{Request, Response, Status};

use super::streaming::{self, Stream};
use super::{lease, required, status, Ctx};
use crate::daemon::events::MOBY;
use crate::daemon::meta::{Error, Labels, Target};

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

/// Where progress goes: dropped rather than waited for if the client is slow.
#[derive(Debug, Clone, Default)]
pub struct Progress(Option<tokio::sync::mpsc::Sender<Result<Any, Status>>>);

impl Progress {
    pub fn send(&self, event: &str, name: &str, progress: i64, total: i64, desc: Option<Descriptor>, parents: Vec<String>) {
        if let Some(tx) = &self.0 {
            let p = tt::Progress { event: event.to_owned(), name: name.to_owned(), parents, progress, total, desc };
            let _ = tx.try_send(Ok(streaming::any(&p)));
        }
    }

    fn event(&self, event: &str) {
        self.send(event, "", 0, 0, None, Vec::new());
    }

    /// A message the client must see ("saved"): waits up to 2 s for room
    /// rather than dropping it, as `send` does when a slow reader has let
    /// the queue fill with byte counts. Only from a blocking thread.
    fn sure(&self, event: &str, name: &str, desc: Option<Descriptor>) {
        let Some(tx) = &self.0 else { return };
        let mut m = Ok(streaming::any(&tt::Progress { event: event.to_owned(), name: name.to_owned(), parents: Vec::new(), progress: 0, total: 0, desc }));
        let until = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match tx.try_send(m) {
                Err(tokio::sync::mpsc::error::TrySendError::Full(back)) if std::time::Instant::now() < until => {
                    m = back;
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => return,
            }
        }
    }
}

/// Asks the client for credentials over its auth stream, from a blocking thread.
type Ask = std::sync::mpsc::SyncSender<Option<Credentials>>;

#[derive(Debug, Clone, Default)]
pub struct Asker(Option<tokio::sync::mpsc::Sender<(String, String, Ask)>>);

impl Asker {
    fn ask(&self, host: &str, reference: &str) -> Option<Credentials> {
        let tx = self.0.as_ref()?;
        let (rtx, rrx) = std::sync::mpsc::sync_channel(1);
        tx.blocking_send((host.to_owned(), reference.to_owned(), rtx)).ok()?;
        rrx.recv_timeout(Duration::from_secs(60)).ok().flatten()
    }

    /// Serves questions over `stream` until the transfer ends.
    fn serve(mut stream: Stream) -> Asker {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, String, Ask)>(1);
        tokio::spawn(async move {
            while let Some((host, reference, reply)) = rx.recv().await {
                let req = tt::AuthRequest { host, reference, wwwauthenticate: Vec::new() };
                if !stream.send(&req).await {
                    let _ = reply.send(None);
                    return;
                }
                let got = tokio::time::timeout(Duration::from_secs(60), stream.recv()).await.ok().flatten();
                let creds = got.and_then(|a| streaming::decode::<tt::AuthResponse>(&a).ok()).and_then(credentials);
                let _ = reply.send(creds);
            }
        });
        Asker(Some(tx))
    }
}

/// An `AuthResponse` as kiri-image's credentials.
fn credentials(r: tt::AuthResponse) -> Option<Credentials> {
    match AuthType::try_from(r.auth_type).ok()? {
        AuthType::Credentials => Some(Credentials { username: r.username, password: r.secret, ..Default::default() }),
        AuthType::Refresh => Some(Credentials { identity_token: r.secret, ..Default::default() }),
        AuthType::Header => {
            let (scheme, value) = r.secret.split_once(' ')?;
            match scheme.to_ascii_lowercase().as_str() {
                "bearer" => Some(Credentials { registry_token: value.to_owned(), ..Default::default() }),
                "basic" => {
                    let pair = String::from_utf8(kiri_image::b64::decode(value)?).ok()?;
                    let (u, p) = pair.split_once(':')?;
                    Some(Credentials { username: u.to_owned(), password: p.to_owned(), ..Default::default() })
                }
                _ => None,
            }
        }
        AuthType::None => None,
    }
}

/// The (os, arch) a client asked for, as Kiri pulls it: one platform, the
/// first asked for; a Mac's or Windows's own OS reads as Linux.
fn platform(ps: &[kiri_api_proto::containerd::types::Platform]) -> kiri_image::Platform {
    let host = kiri_image::Platform::host_linux();
    match ps.first() {
        Some(p) if !p.architecture.is_empty() => {
            let os = if p.os.is_empty() || p.os == "darwin" || p.os == "windows" { "linux".to_owned() } else { p.os.clone() };
            kiri_image::Platform { os, architecture: p.architecture.clone() }
        }
        _ => host,
    }
}

/// `host_dir` names a directory on the daemon's host: only Kiri's own
/// certificate directories may be named (DESIGN.md 9.6).
fn check_host_dir(dir: &str) -> Result<(), Status> {
    if dir.is_empty() {
        return Ok(());
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let allowed = [format!("{home}/{}/certs.d", crate::flavor::STATE.get()), "/etc/kiri/certs.d".to_owned()];
    let p = std::path::Path::new(dir);
    let ok = p.is_absolute() && !p.components().any(|c| matches!(c, std::path::Component::ParentDir)) && allowed.iter().any(|a| p.starts_with(a));
    if ok { Ok(()) } else { Err(Status::permission_denied(format!("host_dir {dir:?}: only {} may be used", allowed.join(" or ")))) }
}

/// The names an image store destination gives a stored image.
fn names(is: &ImageStore, digest: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !is.name.is_empty() {
        out.push(is.name.clone());
    }
    for r in &is.extra_references {
        if r.is_prefix && !r.add_digest {
            continue;
        }
        out.push(if r.add_digest { format!("{}@{digest}", r.name) } else { r.name.clone() });
    }
    out
}

fn desc_of(t: &Target) -> Descriptor {
    super::images::desc(t)
}

/// Records a stored image's blobs in `ns`, with containerd's labels
/// (`gc.ref.content.*` from index and manifest to their children,
/// `containerd.io/uncompressed` on layers, the distribution source).
pub fn record_blobs(ctx: &Ctx, ns: &str, top: &str, source: Option<&Reference>, lease: Option<&str>) -> Result<(), Error> {
    let store = &ctx.engine.store;
    let src: Labels = source.map(|r| (format!("containerd.io/distribution.source.{}", r.registry), r.repository.clone())).into_iter().collect();
    let mut todo = vec![top.to_owned()];
    let mut seen = std::collections::HashSet::new();
    let mut records: Vec<(String, i64, Labels)> = Vec::new();
    while let Some(d) = todo.pop() {
        if !seen.insert(d.clone()) {
            continue;
        }
        let Some(size) = store.blob_size(&d) else { continue };
        let mut labels = src.clone();
        if let Ok(m) = store.read_manifest(&d).and_then(|b| Manifest::parse(&b)) {
            for (n, c) in m.manifests.iter().enumerate().filter(|(_, c)| store.blob_size(&c.digest).is_some()) {
                labels.insert(format!("containerd.io/gc.ref.content.m.{n}"), c.digest.clone());
                todo.push(c.digest.clone());
            }
            if let Some(c) = &m.config {
                labels.insert("containerd.io/gc.ref.content.config".into(), c.digest.clone());
                todo.push(c.digest.clone());
                let diff_ids = super::moby::diff_ids(store, &c.digest);
                for (n, l) in m.layers.iter().enumerate() {
                    labels.insert(format!("containerd.io/gc.ref.content.l.{n}"), l.digest.clone());
                    let mut ll = src.clone();
                    if let Some(id) = diff_ids.get(n) {
                        ll.insert("containerd.io/uncompressed".into(), id.clone());
                    }
                    if let Some(size) = store.blob_size(&l.digest)
                        && seen.insert(l.digest.clone())
                    {
                        records.push((l.digest.clone(), size as i64, ll));
                    }
                }
            }
        }
        records.push((d, size as i64, labels));
    }
    ctx.meta.mutate(ns, |s| {
        let now = crate::daemon::meta::now();
        for (d, size, labels) in &records {
            s.lease_add(lease, "content", d)?;
            let e = s.content.entry(d.clone()).or_insert_with(|| crate::daemon::meta::Content { size: *size, created: now, updated: now, labels: Labels::new() });
            e.labels.extend(labels.clone());
        }
        Ok(())
    })
}

/// Unpacks a stored image for each of the store's unpack configurations
/// (`ctr pull` asks for one): its snapshot chain committed in `ns` from the
/// layers Kiri has (nothing is extracted on the host; the guest unpacks a
/// layer once, when a task first needs it), and its config labelled so the
/// collector keeps the chain while the image exists.
pub fn unpack(ctx: &Ctx, ns: &str, image: &kiri_image::Image, unpacks: &[kiri_api_proto::containerd::types::transfer::UnpackConfiguration], lease: Option<&str>) -> Result<(), Status> {
    if ns == MOBY || unpacks.is_empty() {
        return Ok(());
    }
    let layers = super::snapshots::image_layers(ctx, image).map_err(status)?;
    let top = super::snapshots::unpack_chain(ctx, ns, &layers, lease).map_err(status)?;
    for u in unpacks {
        super::snapshots::check_name(&u.snapshotter)?;
        let sn = if u.snapshotter.is_empty() { super::snapshots::NAME } else { u.snapshotter.as_str() };
        let key = format!("containerd.io/gc.ref.snapshot.{sn}");
        let config = image.config_digest.clone();
        let top = top.clone();
        ctx.meta
            .mutate(ns, |s| {
                if let Some(c) = s.content.get_mut(&config) {
                    c.labels.insert(key.clone(), top.clone());
                    c.updated = crate::daemon::meta::now();
                }
                Ok(())
            })
            .map_err(status)?;
    }
    Ok(())
}

/// The target of a top-level digest in the store.
fn target_of(ctx: &Ctx, digest: &str) -> Result<Target, Error> {
    let size = ctx.engine.store.blob_size(digest).ok_or_else(|| Error::NotFound(format!("{digest}: not in the store")))?;
    let media_type = oci::media_type_of(&ctx.engine.store, digest).map_err(|e| Error::Invalid(e.to_string()))?;
    Ok(Target { media_type, digest: digest.to_owned(), size: size as i64, annotations: Labels::new() })
}

/// What a pull asks for.
#[derive(Debug, Clone)]
pub struct Pull {
    pub reference: Reference,
    pub platform: kiri_image::Platform,
    pub credentials: Option<Credentials>,
    /// The names to store it under; empty: the reference.
    pub names: Vec<String>,
    pub labels: Labels,
    pub lease: Option<String>,
    /// Cancelled when the client goes away (see [`CancelOnDrop`]).
    pub cancel: kiri_image::Cancel,
}

/// Cancels a pull when the RPC that asked for it is dropped (the client
/// hung up or gave up), as containerd's context cancellation does.
pub struct CancelOnDrop(pub kiri_image::Cancel);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Pulls into `ns` (a blocking call). Returns the image and the target its
/// names now point at.
pub fn pull(ctx: &Ctx, ns: &str, p: &Pull, prog: &Progress, asker: &Asker) -> Result<(kiri_image::Image, Target), Status> {
    let engine = &ctx.engine;
    let full = p.reference.full();
    let ir = format!("OCI Registry ({full})");
    prog.event(&format!("Resolving from {ir}"));
    // Blobs land before the image is recorded: hold the collector off them.
    let _job = engine.gc.job();
    let on = |e: kiri_image::Progress| match e {
        kiri_image::Progress::Layer { digest, size, cached } => prog.send(if cached { "already exists" } else { "waiting" }, &format!("layer-{digest}"), 0, size as i64, None, Vec::new()),
        kiri_image::Progress::Downloading { digest, got, size } => prog.send("downloading", &format!("layer-{digest}"), got as i64, size as i64, None, Vec::new()),
        kiri_image::Progress::LayerDone { digest, bytes, .. } => prog.send("complete", &format!("layer-{digest}"), bytes as i64, bytes as i64, None, Vec::new()),
        kiri_image::Progress::Resolved { .. } => prog.event(&format!("Pulling from {ir}")),
        kiri_image::Progress::FromMirror { mirror } => prog.event(&format!("Pulled from the mirror {mirror}")),
        kiri_image::Progress::MirrorFallback { mirror, reason } => prog.event(&format!("The mirror {mirror} failed ({reason}): trying the next")),
    };
    let cancel = p.cancel.clone();
    let fetch = |creds: Option<Credentials>| kiri_image::Client::new().with_credentials(creds).fetch_with(&engine.store, &p.reference, &p.platform, &on, &cancel);
    let mut got = fetch(p.credentials.clone());
    // Refused anonymously: ask the client, once.
    if p.credentials.is_none()
        && matches!(&got, Err(kiri_image::registry::Error::NotFound(_)) | Err(kiri_image::registry::Error::Status { status: 401 | 403, .. }))
        && let Some(c) = asker.ask(p.reference.api_host(), &full)
    {
        got = fetch(Some(c));
    }
    let image = got.map_err(|e| match e {
        kiri_image::registry::Error::NotFound(m) => Status::not_found(m),
        kiri_image::registry::Error::NoPlatform { .. } => Status::not_found(e.to_string()),
        kiri_image::registry::Error::Status { status: 401 | 403, .. } => Status::permission_denied(crate::diag::redact::patterns(&e.to_string())),
        e => Status::unavailable(crate::diag::redact::patterns(&e.to_string())),
    })?;
    let top = image.index_digest.clone().unwrap_or_else(|| image.digest.clone());
    let names = if p.names.is_empty() { vec![full.clone()] } else { p.names.clone() };
    let target = if ns == MOBY {
        let _g = engine.gc.read();
        for n in &names {
            let short = super::moby::short_name(n);
            engine.store.put_image(kiri_image::Image { name: short.clone(), ..image.clone() }).map_err(|e| Status::internal(e.to_string()))?;
            engine.emit_image("pull", &image.config_digest, &short);
        }
        drop(_g);
        let t = target_of(ctx, &top).map_err(status)?;
        if !p.labels.is_empty() {
            for n in &names {
                super::images::put(ctx, ns, n, t.clone(), p.labels.clone(), p.lease.as_deref(), true).map_err(status)?;
            }
        }
        t
    } else {
        let _g = engine.gc.read();
        record_blobs(ctx, ns, &top, Some(&p.reference), p.lease.as_deref()).map_err(status)?;
        drop(_g);
        let t = target_of(ctx, &top).map_err(status)?;
        for n in &names {
            super::images::put(ctx, ns, n, t.clone(), p.labels.clone(), p.lease.as_deref(), true).map_err(status)?;
        }
        t
    };
    for n in &names {
        prog.sure("saved", n, Some(desc_of(&target)));
    }
    prog.event(&format!("Completed pull from {ir}"));
    Ok((image, target))
}

/// An `Any` of the type `M`, or None.
fn as_<M: prost::Message + prost::Name + Default>(a: &Any) -> Option<M> {
    streaming::is::<M>(a).then(|| streaming::decode::<M>(a).ok()).flatten()
}

#[tonic::async_trait]
impl transfer_server::Transfer for Service {
    async fn transfer(&self, req: Request<TransferRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let lease = lease(&req);
        let r = req.into_inner();
        let src = r.source.ok_or_else(|| Status::invalid_argument("source is missing"))?;
        let dst = r.destination.ok_or_else(|| Status::invalid_argument("destination is missing"))?;
        let ctx = self.0.clone();
        let prog = match r.options.map(|o| o.progress_stream).filter(|s| !s.is_empty()) {
            Some(id) => Some(ctx.streams.take(&ns, &id)?),
            None => None,
        };
        // Progress messages go out on the stream's sender; it ends with the transfer.
        let progress = Progress(prog.as_ref().map(|s| s.tx.clone()));
        let out = if let (Some(reg), Some(is)) = (as_::<OciRegistry>(&src), as_::<ImageStore>(&dst)) {
            self.pull(&ns, lease, reg, is, progress).await
        } else if let (Some(is), Some(reg)) = (as_::<ImageStore>(&src), as_::<OciRegistry>(&dst)) {
            self.push(&ns, is, reg, progress).await
        } else if let (Some(imp), Some(is)) = (as_::<ImageImportStream>(&src), as_::<ImageStore>(&dst)) {
            self.import(&ns, lease, imp, is, progress).await
        } else if let (Some(is), Some(exp)) = (as_::<ImageStore>(&src), as_::<ImageExportStream>(&dst)) {
            self.export(&ns, is, exp, progress).await
        } else if let (Some(from), Some(to)) = (as_::<ImageStore>(&src), as_::<ImageStore>(&dst)) {
            self.tag(&ns, lease, from, to, progress).await
        } else if let (Some(imp), Some(exp)) = (as_::<ImageImportStream>(&src), as_::<ImageExportStream>(&dst)) {
            self.echo(&ns, imp, exp).await
        } else {
            Err(Status::unimplemented(format!("transfer from {} to {} is not supported", src.type_url, dst.type_url)))
        };
        drop(prog);
        out.map(Response::new)
    }
}

impl Service {
    async fn pull(&self, ns: &str, lease: Option<String>, reg: OciRegistry, is: ImageStore, progress: Progress) -> Result<(), Status> {
        let reference = Reference::parse(&reg.reference).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let resolver = reg.resolver.unwrap_or_default();
        check_host_dir(&resolver.host_dir)?;
        let asker = match resolver.auth_stream.as_str() {
            "" => Asker::default(),
            id => Asker::serve(self.0.streams.take(ns, id)?),
        };
        crate::daemon::meta::validate_labels(&is.labels.clone().into_iter().collect()).map_err(status)?;
        let (ctx, ns) = (self.0.clone(), ns.to_owned());
        // Names that need the digest (`add_digest`) are given after the pull.
        let plain: Vec<String> = std::iter::once(is.name.clone()).filter(|n| !n.is_empty()).chain(is.extra_references.iter().filter(|r| !r.is_prefix && !r.add_digest).map(|r| r.name.clone())).collect();
        let cancel = kiri_image::Cancel::new();
        let _cancel = CancelOnDrop(cancel.clone());
        let p = Pull { reference, platform: platform(&is.platforms), credentials: None, names: plain, labels: is.labels.clone().into_iter().collect(), lease, cancel };
        super::long_blocking(move || -> Result<(), Status> {
            // No lease given: a temporary one until the image records hold
            // the content, or a collection in between would remove it.
            let mut p = p;
            let (_temp, lease) = super::leases::TempLease::or_own(&ctx.meta, &ns, p.lease.take(), "pull").map_err(status)?;
            p.lease = Some(lease);
            let (image, t) = pull(&ctx, &ns, &p, &progress, &asker)?;
            unpack(&ctx, &ns, &image, &is.unpacks, p.lease.as_deref())?;
            let digest_names: Vec<String> = is.extra_references.iter().filter(|r| r.add_digest).map(|r| format!("{}@{}", r.name, t.digest)).collect();
            for n in digest_names {
                super::images::put(&ctx, &ns, &n, t.clone(), p.labels.clone(), p.lease.as_deref(), true).map_err(status)?;
            }
            let _ = image;
            Ok(())
        })
        .await?
    }

    async fn push(&self, ns: &str, is: ImageStore, reg: OciRegistry, progress: Progress) -> Result<(), Status> {
        let target = Reference::parse(&reg.reference).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let resolver = reg.resolver.unwrap_or_default();
        check_host_dir(&resolver.host_dir)?;
        let asker = match resolver.auth_stream.as_str() {
            "" => Asker::default(),
            id => Asker::serve(self.0.streams.take(ns, id)?),
        };
        let (ctx, ns) = (self.0.clone(), ns.to_owned());
        super::long_blocking(move || -> Result<(), Status> {
            let rec = super::images::get(&ctx, &ns, &is.name).ok_or_else(|| Status::not_found(format!("image {:?}: not found", is.name)))?;
            let image = super::moby::image_for(&ctx.engine.store, &is.name, &rec.target).map_err(|e| Status::failed_precondition(e.to_string()))?;
            progress.event(&format!("Pushing to OCI Registry ({})", target.full()));
            let on = |p: kiri_image::PushProgress| match p {
                kiri_image::PushProgress::Exists { digest } => progress.send("already exists", &digest, 0, 0, None, Vec::new()),
                kiri_image::PushProgress::Uploading { digest, size } => progress.send("uploading", &digest, 0, size as i64, None, Vec::new()),
                kiri_image::PushProgress::Pushed { digest } => progress.send("complete", &digest, 0, 0, None, Vec::new()),
            };
            let mut r = kiri_image::Client::new().push(&ctx.engine.store, &image, &target, &on);
            if matches!(r, Err(kiri_image::registry::Error::Status { status: 401 | 403, .. }))
                && let Some(c) = asker.ask(target.api_host(), &target.full())
            {
                r = kiri_image::Client::new().with_credentials(Some(c)).push(&ctx.engine.store, &image, &target, &on);
            }
            r.map_err(|e| Status::unavailable(crate::diag::redact::patterns(&e.to_string())))?;
            progress.event(&format!("Completed push to OCI Registry ({})", target.full()));
            Ok(())
        })
        .await?
    }

    async fn import(&self, ns: &str, lease: Option<String>, imp: ImageImportStream, is: ImageStore, progress: Progress) -> Result<(), Status> {
        let stream = self.0.streams.take(ns, &imp.stream)?;
        let reader = receive(stream);
        let (ctx, ns) = (self.0.clone(), ns.to_owned());
        super::long_blocking(move || -> Result<(), Status> {
            // As for a pull: a temporary lease when the client gave none.
            let (_temp, lease) = super::leases::TempLease::or_own(&ctx.meta, &ns, lease, "import").map_err(status)?;
            let lease = Some(lease);
            let _job = ctx.engine.gc.job();
            let got = kiri_image::layout::import(&ctx.engine.store, reader).map_err(|e| Status::invalid_argument(format!("import: {e}")))?;
            let labels: Labels = is.labels.clone().into_iter().collect();
            // containerd's naming (core/transfer/image/imagestore.go): the
            // archive's index takes the image name and the complete extra
            // references; each image in it takes the names its annotations
            // give under a prefix reference.
            let mut wanted: Vec<(String, Descriptor, bool)> = Vec::new();
            if let Some(idx) = &got.index {
                let d = Descriptor { media_type: idx.media_type.clone(), digest: idx.digest.clone(), size: idx.size, annotations: Default::default() };
                if !is.name.is_empty() {
                    wanted.push((is.name.clone(), d.clone(), false));
                }
                for r in is.extra_references.iter().filter(|r| !r.is_prefix || r.add_digest) {
                    wanted.push((if r.add_digest { format!("{}@{}", r.name, d.digest) } else { r.name.clone() }, d.clone(), true));
                }
            }
            for img in &got.images {
                let d = Descriptor { media_type: img.media_type.clone(), digest: img.digest.clone(), size: img.size, annotations: Default::default() };
                for r in is.extra_references.iter().filter(|r| r.is_prefix) {
                    match kiri_image::layout::import_name(img, &r.name, r.allow_overwrite) {
                        Some(n) => {
                            wanted.push((n, d.clone(), true));
                            if r.add_digest && !r.skip_named_digest {
                                wanted.push((format!("{}@{}", r.name, d.digest), d.clone(), true));
                            }
                        }
                        None if r.add_digest => wanted.push((format!("{}@{}", r.name, d.digest), d.clone(), true)),
                        None => {}
                    }
                }
            }
            if ns != MOBY {
                let _g = ctx.engine.gc.read();
                let tops: Vec<&str> = got.index.iter().map(|i| i.digest.as_str()).chain(got.images.iter().map(|i| i.digest.as_str())).collect();
                for top in tops {
                    record_blobs(&ctx, &ns, top, None, lease.as_deref()).map_err(status)?;
                }
            }
            for (n, d, extra) in wanted {
                let mut l = labels.clone();
                // Extra names go with the main one, as containerd's do.
                if extra && !is.name.is_empty() {
                    l.insert("containerd.io/gc.bref.image".into(), is.name.clone());
                    l.insert(crate::daemon::meta::EXPIRE.into(), crate::daemon::time::rfc3339(std::time::SystemTime::now()));
                }
                let t = super::images::target(d).map_err(status)?;
                super::images::put(&ctx, &ns, &n, t.clone(), l, lease.as_deref(), true).map_err(status)?;
                if !is.unpacks.is_empty() && let Ok(image) = super::moby::image_for(&ctx.engine.store, &n, &t) {
                    unpack(&ctx, &ns, &image, &is.unpacks, lease.as_deref())?;
                }
                progress.sure("saved", &n, Some(desc_of(&t)));
            }
            progress.event("Completed import");
            Ok(())
        })
        .await?
    }

    async fn export(&self, ns: &str, is: ImageStore, exp: ImageExportStream, progress: Progress) -> Result<(), Status> {
        let stream = self.0.streams.take(ns, &exp.stream)?;
        let (ctx, ns2) = (self.0.clone(), ns.to_owned());
        let wanted: Vec<String> = std::iter::once(is.name.clone()).filter(|n| !n.is_empty()).chain(is.extra_references.iter().map(|r| r.name.clone())).collect();
        if wanted.is_empty() {
            return Err(Status::invalid_argument("no image to export"));
        }
        let images = super::long_blocking(move || -> Result<Vec<(String, oci::Descriptor)>, Status> {
            wanted
                .iter()
                .map(|n| {
                    let rec = super::images::get(&ctx, &ns2, n).ok_or_else(|| Status::not_found(format!("image {n:?}: not found")))?;
                    Ok((n.clone(), oci::Descriptor { media_type: rec.target.media_type, digest: rec.target.digest, size: rec.target.size, ..Default::default() }))
                })
                .collect()
        })
        .await??;
        let opts = kiri_image::layout::ExportOptions {
            platforms: exp.platforms.iter().map(|p| (p.os.clone(), p.architecture.clone())).collect(),
            all_platforms: exp.all_platforms,
            skip_docker_manifest: exp.skip_compatibility_manifest,
        };
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let pump = tokio::spawn(send(stream, rx));
        let store = self.0.engine.store.root().to_path_buf();
        let written = super::long_blocking(move || -> Result<(), Status> {
            let store = kiri_image::Store::open(store).map_err(|e| Status::internal(e.to_string()))?;
            let w = std::io::BufWriter::with_capacity(256 << 10, ChanWriter(tx));
            kiri_image::layout::export(&store, &images, &opts, w).map_err(|e| Status::failed_precondition(format!("export: {e}")))
        })
        .await?;
        let sent = pump.await.map_err(|e| Status::internal(e.to_string()))?;
        written?;
        sent.map_err(|_| Status::cancelled("the client stopped reading the export"))?;
        progress.event("Completed export");
        Ok(())
    }

    /// Import stream to export stream: the bytes back, as containerd's
    /// local transfer does (its tests use it to check the streams).
    async fn echo(&self, ns: &str, imp: ImageImportStream, exp: ImageExportStream) -> Result<(), Status> {
        let reader = receive(self.0.streams.take(ns, &imp.stream)?);
        let out = self.0.streams.take(ns, &exp.stream)?;
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let pump = tokio::spawn(send(out, rx));
        let copied = super::long_blocking(move || {
            let mut reader = reader;
            let mut w = std::io::BufWriter::with_capacity(64 << 10, ChanWriter(tx));
            std::io::copy(&mut reader, &mut w).and_then(|_| std::io::Write::flush(&mut w))
        })
        .await?;
        let sent = pump.await.map_err(|e| Status::internal(e.to_string()))?;
        copied.map_err(|e| Status::cancelled(e.to_string()))?;
        sent.map_err(|_| Status::cancelled("the client stopped reading"))
    }

    async fn tag(&self, ns: &str, lease: Option<String>, from: ImageStore, to: ImageStore, progress: Progress) -> Result<(), Status> {
        let (ctx, ns) = (self.0.clone(), ns.to_owned());
        super::long_blocking(move || -> Result<(), Status> {
            let rec = super::images::get(&ctx, &ns, &from.name).ok_or_else(|| Status::not_found(format!("image {:?}: not found", from.name)))?;
            let labels: Labels = if to.labels.is_empty() { rec.labels.clone() } else { to.labels.clone().into_iter().collect() };
            for n in names(&to, &rec.target.digest) {
                super::images::put(&ctx, &ns, &n, rec.target.clone(), labels.clone(), lease.as_deref(), true).map_err(status)?;
                progress.sure("saved", &n, Some(desc_of(&rec.target)));
            }
            Ok(())
        })
        .await?
    }
}

/// The client's archive bytes, as a blocking reader. Credit (1 MiB) is
/// given back as data is consumed, so at most that much is in flight.
fn receive(mut stream: Stream) -> ChanReader {
    const WINDOW: i32 = 1 << 20;
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let (ack_tx, mut ack_rx) = tokio::sync::mpsc::unbounded_channel::<i32>();
    tokio::spawn(async move {
        if !stream.send(&tt::WindowUpdate { update: WINDOW }).await {
            return;
        }
        loop {
            tokio::select! {
                m = stream.recv() => {
                    let Some(a) = m else { return };
                    let Ok(d) = streaming::decode::<tt::Data>(&a) else { continue };
                    if tx.send(d.data).await.is_err() {
                        return;
                    }
                }
                Some(n) = ack_rx.recv() => {
                    if !stream.send(&tt::WindowUpdate { update: n }).await {
                        return;
                    }
                }
            }
        }
    });
    ChanReader { rx, buf: Vec::new(), at: 0, ack: ack_tx }
}

pub struct ChanReader {
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    at: usize,
    ack: tokio::sync::mpsc::UnboundedSender<i32>,
}

impl std::io::Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.at >= self.buf.len() {
            // A client that names a stream and sends nothing gives up its
            // call after 5 minutes, as on the export side.
            let next = match super::RUNTIME.get() {
                Some(rt) => rt.block_on(tokio::time::timeout(Duration::from_secs(300), self.rx.recv())).map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no data from the client's stream for 5 minutes"))?,
                None => self.rx.blocking_recv(),
            };
            match next {
                Some(b) => {
                    let _ = self.ack.send(b.len() as i32);
                    self.buf = b;
                    self.at = 0;
                }
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

struct ChanWriter(tokio::sync::mpsc::Sender<Vec<u8>>);

impl std::io::Write for ChanWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.blocking_send(b.to_vec()).map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the client went away"))?;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sends export bytes as the client's window allows, then ends the stream.
async fn send(mut stream: Stream, mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>) -> Result<(), ()> {
    const MAX_DATA: usize = 32 << 10;
    let mut credit: i64 = 0;
    while let Some(chunk) = rx.recv().await {
        let mut at = 0;
        while at < chunk.len() {
            while credit <= 0 {
                let a = tokio::time::timeout(Duration::from_secs(300), stream.recv()).await.map_err(drop)?.ok_or(())?;
                if let Ok(w) = streaming::decode::<tt::WindowUpdate>(&a) {
                    credit += i64::from(w.update.max(0));
                }
            }
            let n = (chunk.len() - at).min(MAX_DATA).min(credit as usize);
            if !stream.send(&tt::Data { data: chunk[at..at + n].to_vec() }).await {
                return Err(());
            }
            credit -= n as i64;
            at += n;
        }
    }
    // Done: end our side, and give the client a moment to read the end.
    let Stream { tx, mut rx } = stream;
    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), async { while rx.message().await.ok().flatten().is_some() {} }).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platforms_map_to_linux() {
        let p = |os: &str, arch: &str| kiri_api_proto::containerd::types::Platform { os: os.into(), architecture: arch.into(), ..Default::default() };
        assert_eq!(platform(&[p("darwin", "arm64")]).to_string(), "linux/arm64");
        assert_eq!(platform(&[p("linux", "amd64")]).to_string(), "linux/amd64");
        assert_eq!(platform(&[]), kiri_image::Platform::host_linux());
    }

    #[test]
    fn host_dirs_only_under_kiris_own() {
        assert!(check_host_dir("").is_ok());
        assert!(check_host_dir("/etc/kiri/certs.d").is_ok());
        for bad in ["/etc", "/etc/kiri/certs.d/../../shadow", "relative/certs.d", "/root/.docker"] {
            assert!(check_host_dir(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn auth_responses_become_credentials() {
        let r = |t: AuthType, u: &str, s: &str| credentials(tt::AuthResponse { auth_type: t as i32, username: u.into(), secret: s.into(), expire_at: None });
        assert_eq!(r(AuthType::Credentials, "me", "pw").unwrap().password, "pw");
        assert_eq!(r(AuthType::Refresh, "", "tok").unwrap().identity_token, "tok");
        assert_eq!(r(AuthType::Header, "", "Bearer abc").unwrap().registry_token, "abc");
        assert_eq!(r(AuthType::Header, "", &format!("Basic {}", kiri_image::b64::encode(b"u:p"))).unwrap().username, "u");
        assert!(r(AuthType::None, "", "").is_none());
    }
}

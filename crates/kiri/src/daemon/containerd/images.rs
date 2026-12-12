//! containerd.services.images.v1.Images (DESIGN.md 2.3, 3.7).
//!
//! In every namespace but `moby`, images are records in the metadata store:
//! a name and a target descriptor. In `moby` they are Docker's images
//! (moby.rs): creating one there tags a Docker image, deleting one is
//! `docker rmi`, and the labels a client sets are laid over.

use std::collections::BTreeMap;
use std::sync::Arc;

use kiri_api_proto::containerd::services::images::v1::{
    images_server, CreateImageRequest, CreateImageResponse, DeleteImageRequest, GetImageRequest, GetImageResponse, Image, ImageCreate, ImageDelete, ImageUpdate, ListImagesRequest, ListImagesResponse,
    UpdateImageRequest, UpdateImageResponse,
};
use kiri_api_proto::containerd::types::Descriptor;
use tonic::{Request, Response, Status};

use super::{blocking, lease, required, status, Ctx};
use crate::daemon::events::{Event, MOBY};
use crate::daemon::filter::{Fields, Filter};
use crate::daemon::meta::{self, timestamp, Error, ImageRec, Labels, Target};

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

pub fn to_pb(name: &str, i: &ImageRec) -> Image {
    Image {
        name: name.to_owned(),
        labels: i.labels.clone().into_iter().collect(),
        target: Some(desc(&i.target)),
        created_at: Some(timestamp(i.created)),
        updated_at: Some(timestamp(i.updated)),
    }
}

pub fn desc(t: &Target) -> Descriptor {
    Descriptor { media_type: t.media_type.clone(), digest: t.digest.clone(), size: t.size, annotations: t.annotations.clone().into_iter().collect() }
}

pub fn target(d: Descriptor) -> Result<Target, Error> {
    kiri_image::store::digest_hex(&d.digest).map_err(|e| Error::Invalid(format!("target: {e}")))?;
    if d.size < 0 {
        return Err(Error::Invalid("target: negative size".into()));
    }
    let annotations: Labels = d.annotations.into_iter().collect();
    meta::validate_labels(&annotations)?;
    Ok(Target { media_type: d.media_type, digest: d.digest, size: d.size, annotations })
}

/// Every image `ns` has.
pub fn all(ctx: &Ctx, ns: &str) -> BTreeMap<String, ImageRec> {
    if ns != MOBY {
        return ctx.meta.read(ns, |s| s.images.clone());
    }
    let mut view = super::moby::images(&ctx.engine.store);
    ctx.meta.read(ns, |s| {
        for (n, i) in view.iter_mut() {
            if let Some(o) = s.images.get(n) {
                i.labels.extend(o.labels.clone());
            }
        }
    });
    view
}

pub fn get(ctx: &Ctx, ns: &str, name: &str) -> Option<ImageRec> {
    if ns != MOBY {
        return ctx.meta.read(ns, |s| s.images.get(name).cloned());
    }
    let i = super::moby::image(&ctx.engine.store, name)?;
    let t = i.pulled_at.saturating_mul(1_000_000_000);
    let mut rec = ImageRec { target: super::moby::target(&ctx.engine.store, &i), created: t, updated: t, labels: Labels::new() };
    ctx.meta.read(ns, |s| {
        if let Some(o) = s.images.get(name) {
            rec.labels.extend(o.labels.clone());
        }
    });
    Some(rec)
}

/// Creates `name`, or with `replace`, points an existing one at `target`
/// (a pull or an import storing what it fetched). Publishes the event.
pub fn put(ctx: &Ctx, ns: &str, name: &str, target: Target, labels: Labels, lease: Option<&str>, replace: bool) -> Result<ImageRec, Error> {
    meta::validate_image_name(name)?;
    meta::validate_labels(&labels)?;
    let now = meta::now();
    let existed = get(ctx, ns, name).is_some();
    if existed && !replace {
        return Err(Error::Exists(format!("image {name:?}: already exists")));
    }
    let rec = if ns == MOBY {
        // Docker's image: everything it names must be here already.
        let image = super::moby::image_for(&ctx.engine.store, name, &target).map_err(|e| Error::Precondition(format!("image {name}: {e}")))?;
        let _g = ctx.engine.gc.read();
        ctx.engine.store.put_image(image.clone())?;
        ctx.meta.mutate(ns, |s| {
            s.lease_add(lease, "images", name)?;
            if labels.is_empty() {
                s.images.remove(name);
            } else {
                s.images.insert(name.to_owned(), ImageRec { target: target.clone(), created: now, updated: now, labels: labels.clone() });
            }
            Ok(())
        })?;
        ctx.engine.emit_image(if existed { "tag" } else { "pull" }, &image.config_digest, &image.name);
        return get(ctx, ns, name).ok_or_else(|| Error::Io("image vanished".into()));
    } else {
        let _g = ctx.engine.gc.read();
        ctx.meta.mutate(ns, |s| {
            if !s.images.contains_key(name) && s.images.len() >= meta::MAX_IMAGES {
                return Err(Error::TooMany(format!("at most {} images in a namespace", meta::MAX_IMAGES)));
            }
            s.lease_add(lease, "images", name)?;
            let created = s.images.get(name).map_or(now, |i| i.created);
            let rec = ImageRec { target, created, updated: now, labels };
            s.images.insert(name.to_owned(), rec.clone());
            Ok(rec)
        })?
    };
    let (topic, fields) = (if existed { "/images/update" } else { "/images/create" }, vec![("name", name.to_owned())]);
    let l = rec.labels.clone().into_iter().collect();
    if existed {
        ctx.engine.bus.publish(&Event::new(ns, topic, &ImageUpdate { name: name.to_owned(), labels: l }, fields));
    } else {
        ctx.engine.bus.publish(&Event::new(ns, topic, &ImageCreate { name: name.to_owned(), labels: l }, fields));
    }
    Ok(rec)
}

/// Deletes `name` (in `moby`, `docker rmi` of that tag). With `target`,
/// only if it still points there.
pub fn delete(ctx: &Ctx, ns: &str, name: &str, want: Option<&str>) -> Result<(), Error> {
    let current = get(ctx, ns, name).ok_or_else(|| Error::NotFound(format!("image {name:?}: not found")))?;
    if want.is_some_and(|d| d != current.target.digest) {
        return Err(Error::Precondition(format!("image {name:?} points at {}, not {}", current.target.digest, want.unwrap_or_default())));
    }
    if ns == MOBY {
        let i = super::moby::image(&ctx.engine.store, name).ok_or_else(|| Error::NotFound(format!("image {name:?}: not found")))?;
        let engine = &ctx.engine;
        let other_tags = engine.store.images()?.iter().any(|o| o.config_digest == i.config_digest && o.name != i.name);
        if !other_tags && let Some(c) = engine.each(|c| (c.spec.image_id == i.config_digest).then(|| c.short_id().to_owned())).first() {
            return Err(Error::Precondition(format!("image {name} is in use by Docker container {c}")));
        }
        engine.store.remove_image(&i.name)?;
        ctx.meta.mutate(ns, |s| {
            s.images.remove(name);
            Ok(())
        })?;
        engine.emit_image("untag", &i.config_digest, &i.name);
        if !other_tags {
            engine.emit_image("delete", &i.config_digest, &i.name);
        }
        return Ok(());
    }
    ctx.meta.mutate(ns, |s| s.images.remove(name).map(drop).ok_or_else(|| Error::NotFound(format!("image {name:?}: not found"))))?;
    ctx.engine.bus.publish(&Event::new(ns, "/images/delete", &ImageDelete { name: name.to_owned() }, vec![("name", name.to_owned())]));
    Ok(())
}

/// Runs the collector now (`sync`) or soon.
pub async fn collect(ctx: &Arc<Ctx>, sync: bool) -> Result<(), Status> {
    if sync {
        let c = ctx.clone();
        blocking(move || crate::daemon::gc::collect(&c.engine, false)).await?.map_err(|e| Status::internal(e.to_string()))?;
    } else {
        ctx.engine.gc.schedule();
    }
    Ok(())
}

/// `name`, `target.digest`, `target.mediatype`, `labels.<key>`.
struct I<'a>(&'a str, &'a ImageRec);

impl Fields for I<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "name" => self.0.to_owned(),
            "target" => match path.get(1)?.as_str() {
                "digest" => self.1.target.digest.clone(),
                "mediatype" => self.1.target.media_type.clone(),
                _ => return None,
            },
            "labels" => self.1.labels.get(&path[1..].join("."))?.clone(),
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

#[tonic::async_trait]
impl images_server::Images for Service {
    async fn get(&self, req: Request<GetImageRequest>) -> Result<Response<GetImageResponse>, Status> {
        let ns = required(&req)?;
        let name = req.into_inner().name;
        let ctx = self.0.clone();
        let n = name.clone();
        let i = blocking(move || get(&ctx, &ns, &n)).await?.ok_or_else(|| Status::not_found(format!("image {name:?}: not found")))?;
        Ok(Response::new(GetImageResponse { image: Some(to_pb(&name, &i)) }))
    }

    async fn list(&self, req: Request<ListImagesRequest>) -> Result<Response<ListImagesResponse>, Status> {
        let ns = required(&req)?;
        let filters = req.into_inner().filters;
        let ctx = self.0.clone();
        // Parsed and matched off the gRPC thread: a filter can be costly.
        let images = blocking(move || -> Result<Vec<_>, Status> {
            let filter = Filter::parse_all(&filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
            Ok(all(&ctx, &ns).iter().filter(|(n, i)| filter.matches(&I(n, i))).map(|(n, i)| to_pb(n, i)).collect())
        })
        .await??;
        Ok(Response::new(ListImagesResponse { images }))
    }

    async fn create(&self, req: Request<CreateImageRequest>) -> Result<Response<CreateImageResponse>, Status> {
        let ns = required(&req)?;
        let lease = lease(&req);
        let i = req.into_inner().image.ok_or_else(|| Status::invalid_argument("image is missing"))?;
        let t = target(i.target.ok_or_else(|| Status::invalid_argument("image target is missing"))?).map_err(status)?;
        let ctx = self.0.clone();
        let name = i.name.clone();
        let rec = blocking(move || put(&ctx, &ns, &i.name, t, i.labels.into_iter().collect(), lease.as_deref(), false)).await?.map_err(status)?;
        Ok(Response::new(CreateImageResponse { image: Some(to_pb(&name, &rec)) }))
    }

    async fn update(&self, req: Request<UpdateImageRequest>) -> Result<Response<UpdateImageResponse>, Status> {
        let ns = required(&req)?;
        let lease = lease(&req);
        let r = req.into_inner();
        let i = r.image.ok_or_else(|| Status::invalid_argument("image is missing"))?;
        let paths = r.update_mask.map(|m| m.paths).unwrap_or_default();
        let ctx = self.0.clone();
        let name = i.name.clone();
        let rec = blocking(move || -> Result<ImageRec, Error> {
            let current = get(&ctx, &ns, &i.name).ok_or_else(|| Error::NotFound(format!("image {:?}: not found", i.name)))?;
            let given_target = i.target.map(target).transpose()?;
            let mut t = current.target.clone();
            let given_labels: Labels = i.labels.into_iter().collect();
            let labels = meta::apply_labels(&current.labels, &given_labels, &paths, &mut |p| {
                if p == "target" {
                    t = given_target.clone().ok_or_else(|| Error::Invalid("target is missing".into()))?;
                    Ok(())
                } else if p == "annotations" {
                    t.annotations = given_target.as_ref().map(|g| g.annotations.clone()).unwrap_or_default();
                    Ok(())
                } else if let Some(k) = p.strip_prefix("annotations.") {
                    match given_target.as_ref().and_then(|g| g.annotations.get(k)).filter(|v| !v.is_empty()) {
                        Some(v) => t.annotations.insert(k.to_owned(), v.clone()),
                        None => t.annotations.remove(k),
                    };
                    Ok(())
                } else {
                    Err(Error::Invalid(format!("cannot update {p:?} field on image {:?}", i.name)))
                }
            })?;
            // No mask: the whole image is replaced, target included.
            if paths.is_empty()
                && let Some(g) = given_target
            {
                t = g;
            }
            put(&ctx, &ns, &i.name, t, labels, lease.as_deref(), true)
        })
        .await?
        .map_err(status)?;
        Ok(Response::new(UpdateImageResponse { image: Some(to_pb(&name, &rec)) }))
    }

    async fn delete(&self, req: Request<DeleteImageRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        let want = r.target.map(|t| t.digest);
        blocking(move || delete(&ctx, &ns, &r.name, want.as_deref())).await?.map_err(status)?;
        collect(&self.0, r.sync).await?;
        Ok(Response::new(()))
    }
}

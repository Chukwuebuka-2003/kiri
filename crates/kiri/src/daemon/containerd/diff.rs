//! containerd.services.diff.v1.Diff (DESIGN.md 2.4, 3.2): `Apply` for
//! layers a client unpacks into Kiri's own extraction snapshots. Kiri
//! never mounts what a client describes: Apply takes only the mounts the
//! snapshotter handed out, recognised by the snapshot id in their path,
//! and records which blob the snapshot now holds. The layer reaches the
//! guest when a task first needs it. `Diff` (computing a layer from two
//! mount sets) comes later.

use std::sync::Arc;

use kiri_api_proto::containerd::services::diff::v1::{diff_server, ApplyRequest, ApplyResponse};
use kiri_api_proto::containerd::types::{Descriptor, Mount};
use tonic::{Request, Response, Status};

use super::{blocking, required, status, Ctx};
use crate::daemon::meta::{self, Error, SnapKind};

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

pub const TAR: &str = "application/vnd.oci.image.layer.v1.tar";

/// The Kiri snapshot id a mount names, if it is one of Kiri's: a path
/// `…/rootfs-view/<namespace>/<id>` as its source or as an overlay's
/// `upperdir=` (the Go unpacker turns a lone bind into that).
pub fn kiri_id(mounts: &[Mount], ns: &str) -> Option<String> {
    let [m] = mounts else { return None };
    let path = if m.r#type == "bind" { m.source.clone() } else { m.options.iter().find_map(|o| o.strip_prefix("upperdir=")).map(str::to_owned)? };
    let path = path.replace('\\', "/");
    let root = super::snapshots::view_root();
    let root = root.to_string_lossy().replace('\\', "/");
    // As the peer names it: the root itself, or (WSL) a UNC path ending in it.
    let rest = path.strip_prefix(&root).or_else(|| path.find(&root).map(|i| &path[i + root.len()..]))?;
    let mut parts = rest.trim_start_matches('/').split('/');
    let (Some(n), Some(id), None) = (parts.next(), parts.next(), parts.next()) else { return None };
    (n == ns && meta::valid_kiri_id(id)).then(|| id.to_owned())
}

pub fn apply(ctx: &Ctx, ns: &str, desc: Descriptor, mounts: &[Mount]) -> Result<Descriptor, Error> {
    let id = kiri_id(mounts, ns).ok_or_else(|| Error::Invalid("Kiri applies layers only to its own snapshots' mounts: rootfs must come from the Kiri snapshotter".into()))?;
    kiri_image::store::digest_hex(&desc.digest).map_err(|e| Error::Invalid(e.to_string()))?;
    if desc.media_type.contains("encrypted") {
        return Err(Error::Invalid(format!("{}: encrypted layers are not supported", desc.media_type)));
    }
    let key = ctx
        .meta
        .read(ns, |s| s.snapshots.iter().find(|(_, n)| n.id == id && n.kind == SnapKind::Active).map(|(k, _)| k.clone()))
        .ok_or_else(|| Error::NotFound("no active snapshot has that mount".into()))?;
    let visible = ns == crate::daemon::events::MOBY || ctx.meta.read(ns, |s| s.content.contains_key(&desc.digest));
    if !visible || ctx.engine.store.blob_size(&desc.digest).is_none() {
        return Err(Error::NotFound(format!("content {}: not found", desc.digest)));
    }
    let diff_id = super::snapshots::diff_id_of(ctx, &desc.digest)?;
    let applied = (desc.digest.clone(), diff_id.clone());
    ctx.meta.mutate(ns, |s| {
        let snap = s.snapshots.get_mut(&key).ok_or_else(|| Error::NotFound(format!("snapshot {key:?}: not found")))?;
        if snap.used || snap.applied.is_some() {
            return Err(Error::Precondition(format!("snapshot {key:?} already holds a layer")));
        }
        snap.applied = Some(applied);
        snap.updated = meta::now();
        Ok(())
    })?;
    Ok(Descriptor { media_type: TAR.into(), digest: diff_id, size: 0, annotations: Default::default() })
}

#[tonic::async_trait]
impl diff_server::Diff for Service {
    async fn apply(&self, req: Request<ApplyRequest>) -> Result<Response<ApplyResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let desc = r.diff.ok_or_else(|| Status::invalid_argument("diff descriptor is required"))?;
        let ctx = self.0.clone();
        let applied = blocking(move || apply(&ctx, &ns, desc, &r.mounts)).await?.map_err(status)?;
        Ok(Response::new(ApplyResponse { applied: Some(applied) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_kiri_mounts_are_recognised() {
        let root = super::super::snapshots::view_root();
        let id = "a".repeat(64);
        let src = root.join("default").join(&id).to_string_lossy().into_owned();
        let bind = |s: &str| vec![Mount { r#type: "bind".into(), source: s.into(), target: String::new(), options: vec!["rbind".into(), "rw".into()] }];
        assert_eq!(kiri_id(&bind(&src), "default"), Some(id.clone()));
        // Another namespace's snapshot, a path that climbs, a foreign path.
        assert_eq!(kiri_id(&bind(&src), "other"), None);
        assert_eq!(kiri_id(&bind(&format!("{src}/../../x")), "default"), None);
        assert_eq!(kiri_id(&bind("/var/lib/containerd/snap/1"), "default"), None);
        assert_eq!(kiri_id(&bind(&root.join("default").join("..").join(&id).to_string_lossy()), "default"), None);
        let overlay = vec![Mount { r#type: "overlay".into(), source: "overlay".into(), target: String::new(), options: vec!["rw".into(), format!("upperdir={src}")] }];
        assert_eq!(kiri_id(&overlay, "default"), Some(id));
        let two = [bind(&src), bind(&src)].concat();
        assert_eq!(kiri_id(&two, "default"), None);
    }
}

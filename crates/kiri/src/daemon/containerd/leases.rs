//! containerd.services.leases.v1.Leases (DESIGN.md 3.6).
//!
//! A lease keeps what is made under it (the `containerd-lease` header on a
//! call) from the collector until it is deleted or its
//! `containerd.io/gc.expire` passes. Bounded: 4096 leases per namespace,
//! of which at most 1024 without an expiry.

use std::sync::Arc;

use kiri_api_proto::containerd::services::leases::v1::{
    leases_server, AddResourceRequest, CreateRequest, CreateResponse, DeleteRequest, DeleteResourceRequest, Lease, ListRequest, ListResourcesRequest, ListResourcesResponse, ListResponse, Resource,
};
use tonic::{Request, Response, Status};

use super::{blocking, required, status, Ctx};
use crate::daemon::filter::{Fields, Filter};
use crate::daemon::meta::{self, timestamp, Error, Labels};

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

fn to_pb(id: &str, l: &meta::Lease) -> Lease {
    Lease { id: id.to_owned(), created_at: Some(timestamp(l.created)), labels: l.labels.clone().into_iter().collect() }
}

/// Resource types containerd knows: `content`, `ingests`, `images`,
/// `snapshots/<snapshotter>`. Their ids are checked as what they name.
fn resource(r: Resource) -> Result<(String, String), Error> {
    match r.r#type.as_str() {
        "content" => {
            kiri_image::store::digest_hex(&r.id).map_err(|e| Error::Invalid(e.to_string()))?;
        }
        "ingests" => crate::daemon::ingest::validate_ref(&r.id)?,
        "images" => meta::validate_image_name(&r.id)?,
        t if t.starts_with("snapshots/") && meta::validate_identifier(&t["snapshots/".len()..]).is_ok() => {
            if r.id.is_empty() || r.id.len() > 4096 {
                return Err(Error::Invalid("snapshot key: empty or too long".into()));
            }
        }
        t => return Err(Error::Invalid(format!("unsupported resource type {t:?}"))),
    }
    Ok((r.r#type, r.id))
}

fn random_id() -> String {
    let mut b = [0u8; 12];
    crate::daemon::engine::random_fill(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{hex}", meta::now())
}

struct L<'a>(&'a str, &'a meta::Lease);

impl Fields for L<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "id" => self.0.to_owned(),
            "labels" => self.1.labels.get(&path[1..].join("."))?.clone(),
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

pub fn create(ctx: &Ctx, ns: &str, id: String, labels: Labels) -> Result<(String, meta::Lease), Error> {
    let id = if id.is_empty() { random_id() } else { id };
    meta::validate_lease_id(&id)?;
    meta::validate_labels(&labels)?;
    if let Some(v) = labels.get(meta::EXPIRE)
        && crate::daemon::time::parse_rfc3339(v).is_none()
    {
        return Err(Error::Invalid(format!("{}: {v:?} is not an RFC 3339 time", meta::EXPIRE)));
    }
    let lease = meta::Lease { created: meta::now(), labels, resources: Default::default() };
    ctx.meta.mutate(ns, |s| {
        if s.leases.contains_key(&id) {
            return Err(Error::Exists(format!("lease {id:?}: already exists")));
        }
        if s.leases.len() >= meta::MAX_LEASES {
            return Err(Error::TooMany(format!("at most {} leases in a namespace", meta::MAX_LEASES)));
        }
        if lease.expires().is_none() && s.leases.values().filter(|l| l.expires().is_none()).count() >= meta::MAX_LEASES_NO_EXPIRY {
            return Err(Error::TooMany(format!("at most {} leases without {} in a namespace", meta::MAX_LEASES_NO_EXPIRY, meta::EXPIRE)));
        }
        s.leases.insert(id.clone(), lease.clone());
        Ok(())
    })?;
    Ok((id, lease))
}

#[tonic::async_trait]
impl leases_server::Leases for Service {
    async fn create(&self, req: Request<CreateRequest>) -> Result<Response<CreateResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        let (id, l) = blocking(move || create(&ctx, &ns, r.id, r.labels.into_iter().collect())).await?.map_err(status)?;
        Ok(Response::new(CreateResponse { lease: Some(to_pb(&id, &l)) }))
    }

    async fn delete(&self, req: Request<DeleteRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        let id = r.id.clone();
        blocking(move || ctx.meta.mutate(&ns, |s| s.leases.remove(&id).map(drop).ok_or_else(|| Error::NotFound(format!("lease {id:?}: not found"))))).await?.map_err(status)?;
        super::images::collect(&self.0, r.sync).await?;
        Ok(Response::new(()))
    }

    async fn list(&self, req: Request<ListRequest>) -> Result<Response<ListResponse>, Status> {
        let ns = required(&req)?;
        let filters = req.into_inner().filters;
        let ctx = self.0.clone();
        // Matched off the gRPC thread and outside the metadata lock.
        let leases = blocking(move || -> Result<Vec<_>, Status> {
            let filter = Filter::parse_all(&filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
            let all: Vec<(String, meta::Lease)> = ctx.meta.read(&ns, |s| s.leases.iter().map(|(id, l)| (id.clone(), l.clone())).collect());
            Ok(all.iter().filter(|(id, l)| filter.matches(&L(id, l))).map(|(id, l)| to_pb(id, l)).collect())
        })
        .await??;
        Ok(Response::new(ListResponse { leases }))
    }

    async fn add_resource(&self, req: Request<AddResourceRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let res = resource(r.resource.ok_or_else(|| Status::invalid_argument("resource is missing"))?).map_err(status)?;
        let ctx = self.0.clone();
        blocking(move || ctx.meta.mutate(&ns, |s| s.lease_add(Some(&r.id), &res.0, &res.1))).await?.map_err(status)?;
        Ok(Response::new(()))
    }

    async fn delete_resource(&self, req: Request<DeleteResourceRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let res = r.resource.ok_or_else(|| Status::invalid_argument("resource is missing"))?;
        let ctx = self.0.clone();
        blocking(move || {
            ctx.meta.mutate(&ns, |s| {
                let l = s.leases.get_mut(&r.id).ok_or_else(|| Error::NotFound(format!("lease {:?}: not found", r.id)))?;
                l.resources.remove(&(res.r#type, res.id));
                Ok(())
            })
        })
        .await?
        .map_err(status)?;
        self.0.engine.gc.schedule();
        Ok(Response::new(()))
    }

    async fn list_resources(&self, req: Request<ListResourcesRequest>) -> Result<Response<ListResourcesResponse>, Status> {
        let ns = required(&req)?;
        let id = req.into_inner().id;
        let resources = self
            .0
            .meta
            .read(&ns, |s| s.leases.get(&id).map(|l| l.resources.iter().map(|(t, i)| Resource { id: i.clone(), r#type: t.clone() }).collect::<Vec<_>>()))
            .ok_or_else(|| Status::not_found(format!("lease {id:?}: not found")))?;
        Ok(Response::new(ListResourcesResponse { resources }))
    }
}

/// A lease for one call made without one, removed when the call ends: what
/// the call records is not collected before an image record holds it (as
/// containerd's own `WithLease` for a lease-less pull or import).
pub struct TempLease<'a> {
    pub name: String,
    ns: String,
    meta: &'a meta::Meta,
}

impl<'a> TempLease<'a> {
    pub fn new(meta: &'a meta::Meta, ns: &str, what: &str) -> Result<Self, Error> {
        let name = format!("kiri-{what}-{}", crate::daemon::engine::random_hex(8));
        // Expires on its own too, should the daemon stop before the drop.
        let mut labels = Labels::new();
        labels.insert(meta::EXPIRE.into(), crate::daemon::time::rfc3339(std::time::SystemTime::now() + std::time::Duration::from_secs(24 * 3600)));
        let lease = meta::Lease { created: meta::now(), labels, resources: Default::default() };
        meta.mutate(ns, |s| {
            s.leases.insert(name.clone(), lease);
            Ok(())
        })?;
        Ok(TempLease { name, ns: ns.to_owned(), meta })
    }

    /// The caller's own lease when it gave one, else a temporary one.
    pub fn or_own(meta: &'a meta::Meta, ns: &str, own: Option<String>, what: &str) -> Result<(Option<Self>, String), Error> {
        match own {
            Some(l) => Ok((None, l)),
            None => {
                let t = Self::new(meta, ns, what)?;
                let name = t.name.clone();
                Ok((Some(t), name))
            }
        }
    }
}

impl Drop for TempLease<'_> {
    fn drop(&mut self) {
        let _ = self.meta.mutate(&self.ns, |s| {
            s.leases.remove(&self.name);
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_temporary_lease_holds_until_dropped() {
        let dir = std::env::temp_dir().join(format!("kiri-templease-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let m = meta::Meta::open(&dir).unwrap();
        let (t, name) = TempLease::or_own(&m, "default", None, "pull").unwrap();
        assert!(m.read("default", |s| s.leases.contains_key(&name)));
        m.mutate("default", |s| s.lease_add(Some(&name), "content", "sha256:aa")).unwrap();
        assert!(m.read("default", |s| s.leases[&name].labels.contains_key(meta::EXPIRE)));
        drop(t);
        assert!(!m.read("default", |s| s.leases.contains_key(&name)));
        // A lease the caller gave is used as is and left alone.
        let (none, own) = TempLease::or_own(&m, "default", Some("mine".into()), "pull").unwrap();
        assert!(none.is_none());
        assert_eq!(own, "mine");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

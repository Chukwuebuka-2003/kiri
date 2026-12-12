//! containerd.services.namespaces.v1.Namespaces, on `meta.rs`. Changes are
//! published as `/namespaces/*` events in the namespace concerned, as
//! containerd does.

use std::collections::HashMap;
use std::sync::Arc;

use kiri_api_proto::containerd::events as ev;
use kiri_api_proto::containerd::services::namespaces::v1::{
    namespaces_server, CreateNamespaceRequest, CreateNamespaceResponse, DeleteNamespaceRequest, GetNamespaceRequest, GetNamespaceResponse, ListNamespacesRequest, ListNamespacesResponse, Namespace, UpdateNamespaceRequest,
    UpdateNamespaceResponse,
};
use tonic::{Request, Response, Status};

use super::{status, Ctx};
use crate::daemon::events::Event;
use crate::daemon::filter::{Fields, Filter};
use crate::daemon::meta::Labels;

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

fn to_pb(name: String, labels: Labels) -> Namespace {
    Namespace { name, labels: labels.into_iter().collect() }
}

fn labels(l: HashMap<String, String>) -> Labels {
    l.into_iter().collect()
}

/// A metadata change on a blocking thread: it writes a file.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Status> {
    tokio::task::spawn_blocking(f).await.map_err(|e| Status::internal(e.to_string()))
}

/// `name` and `labels.<key>` for List's filter.
struct N<'a>(&'a Namespace);

impl Fields for N<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "name" => self.0.name.clone(),
            "labels" => self.0.labels.get(&path[1..].join(".")).cloned()?,
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

#[tonic::async_trait]
impl namespaces_server::Namespaces for Service {
    async fn get(&self, req: Request<GetNamespaceRequest>) -> Result<Response<GetNamespaceResponse>, Status> {
        let name = req.into_inner().name;
        let l = self.0.meta.namespace(&name).map_err(status)?;
        Ok(Response::new(GetNamespaceResponse { namespace: Some(to_pb(name, l)) }))
    }

    async fn list(&self, req: Request<ListNamespacesRequest>) -> Result<Response<ListNamespacesResponse>, Status> {
        let f = req.into_inner().filter;
        let ctx = self.0.clone();
        let namespaces = super::blocking(move || -> Result<Vec<_>, Status> {
            let filter = Filter::parse_all(&[f]).map_err(|e| Status::invalid_argument(e.to_string()))?;
            Ok(ctx.meta.namespaces().into_iter().map(|(n, l)| to_pb(n, l)).filter(|n| filter.matches(&N(n))).collect())
        })
        .await??;
        Ok(Response::new(ListNamespacesResponse { namespaces }))
    }

    async fn create(&self, req: Request<CreateNamespaceRequest>) -> Result<Response<CreateNamespaceResponse>, Status> {
        let ns = req.into_inner().namespace.ok_or_else(|| Status::invalid_argument("namespace is missing"))?;
        let (meta, name, l) = (self.0.meta.clone(), ns.name.clone(), labels(ns.labels.clone()));
        blocking(move || meta.create_namespace(&name, l)).await?.map_err(status)?;
        self.0.engine.bus.publish(&Event::new(&ns.name, "/namespaces/create", &ev::NamespaceCreate { name: ns.name.clone(), labels: ns.labels.clone() }, vec![("name", ns.name.clone())]));
        Ok(Response::new(CreateNamespaceResponse { namespace: Some(ns) }))
    }

    async fn update(&self, req: Request<UpdateNamespaceRequest>) -> Result<Response<UpdateNamespaceResponse>, Status> {
        let r = req.into_inner();
        let ns = r.namespace.ok_or_else(|| Status::invalid_argument("namespace is missing"))?;
        let paths = r.update_mask.map(|m| m.paths).unwrap_or_default();
        let (meta, name) = (self.0.meta.clone(), ns.name.clone());
        let l = blocking(move || meta.update_namespace(&name, labels(ns.labels), &paths)).await?.map_err(status)?;
        let ns = to_pb(ns.name, l);
        self.0.engine.bus.publish(&Event::new(&ns.name, "/namespaces/update", &ev::NamespaceUpdate { name: ns.name.clone(), labels: ns.labels.clone() }, vec![("name", ns.name.clone())]));
        Ok(Response::new(UpdateNamespaceResponse { namespace: Some(ns) }))
    }

    async fn delete(&self, req: Request<DeleteNamespaceRequest>) -> Result<Response<()>, Status> {
        let name = req.into_inner().name;
        let (meta, n) = (self.0.meta.clone(), name.clone());
        blocking(move || meta.delete_namespace(&n)).await?.map_err(status)?;
        super::layerfs::remove_namespace(&super::snapshots::view_root(), &name);
        self.0.engine.bus.publish(&Event::new(&name, "/namespaces/delete", &ev::NamespaceDelete { name: name.clone() }, vec![("name", name.clone())]));
        Ok(Response::new(()))
    }
}

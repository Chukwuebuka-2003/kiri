//! containerd.services.introspection.v1.Introspection.
//!
//! Plugins lists what Kiri serves, as containerd plugins, so clients that
//! look for a service or a capability find it. Only what is really served
//! is listed (later phases add snapshotters, runtimes and the rest as they
//! arrive), and none carries an `init_err`: containerd's own client
//! tests stop at the first one.

use std::sync::Arc;

use kiri_api_proto::containerd::services::introspection::v1::{introspection_server, Plugin, PluginInfoRequest, PluginInfoResponse, PluginsRequest, PluginsResponse, ServerResponse};
use kiri_api_proto::containerd::types::Platform;
use tonic::{Request, Response, Status};

use super::Ctx;
use crate::daemon::filter::{Fields, Filter};

/// (type, id, requires) of every plugin served.
const PLUGINS: &[(&str, &str, &[&str])] = &[
    ("io.containerd.event.v1", "exchange", &[]),
    ("io.containerd.content.v1", "content", &[]),
    ("io.containerd.metadata.v1", "bolt", &["io.containerd.content.v1", "io.containerd.event.v1"]),
    ("io.containerd.gc.v1", "scheduler", &["io.containerd.metadata.v1"]),
    ("io.containerd.lease.v1", "manager", &["io.containerd.metadata.v1"]),
    ("io.containerd.transfer.v1", "local", &["io.containerd.lease.v1", "io.containerd.metadata.v1"]),
    ("io.containerd.streaming.v1", "manager", &["io.containerd.metadata.v1"]),
    ("io.containerd.grpc.v1", "version", &[]),
    ("io.containerd.grpc.v1", "healthcheck", &[]),
    ("io.containerd.grpc.v1", "introspection", &[]),
    ("io.containerd.grpc.v1", "namespaces", &[]),
    ("io.containerd.grpc.v1", "events", &["io.containerd.event.v1"]),
    ("io.containerd.grpc.v1", "content", &["io.containerd.content.v1"]),
    ("io.containerd.grpc.v1", "images", &["io.containerd.metadata.v1", "io.containerd.gc.v1"]),
    ("io.containerd.grpc.v1", "leases", &["io.containerd.lease.v1"]),
    ("io.containerd.grpc.v1", "transfer", &["io.containerd.transfer.v1", "io.containerd.streaming.v1"]),
    ("io.containerd.grpc.v1", "streaming", &["io.containerd.streaming.v1"]),
    ("io.containerd.grpc.v1", "cri", &["io.containerd.event.v1"]),
    // One snapshotter, under every name clients ask for (DESIGN.md 3.2).
    ("io.containerd.snapshotter.v1", "overlayfs", &[]),
    ("io.containerd.snapshotter.v1", "erofs", &[]),
    ("io.containerd.snapshotter.v1", "native", &[]),
    ("io.containerd.snapshotter.v1", "kiri", &[]),
    ("io.containerd.differ.v1", "walking", &[]),
    // One runtime, likewise.
    ("io.containerd.runtime.v2", "task", &["io.containerd.event.v1", "io.containerd.metadata.v1"]),
    ("io.containerd.grpc.v1", "snapshots", &["io.containerd.snapshotter.v1"]),
    ("io.containerd.grpc.v1", "diff", &["io.containerd.differ.v1"]),
    ("io.containerd.grpc.v1", "containers", &["io.containerd.metadata.v1"]),
    ("io.containerd.grpc.v1", "tasks", &["io.containerd.runtime.v2", "io.containerd.metadata.v1"]),
];

pub fn plugins() -> Vec<Plugin> {
    PLUGINS
        .iter()
        .map(|(t, id, requires)| Plugin {
            r#type: (*t).to_owned(),
            id: (*id).to_owned(),
            requires: requires.iter().map(|r| format!("{r}.*")).collect(),
            // The CRI runs Linux containers of the engine's architecture.
            platforms: if *id == "cri" || t.ends_with("snapshotter.v1") || t.ends_with("runtime.v2") {
                vec![Platform { os: "linux".into(), architecture: super::arch().into(), ..Default::default() }]
            } else {
                Vec::new()
            },
            ..Default::default()
        })
        .collect()
}

/// containerd's plugin adaptor: `type` and `id`.
struct P<'a>(&'a Plugin);

impl Fields for P<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "type" => &self.0.r#type,
            "id" => &self.0.id,
            _ => return None,
        };
        (!v.is_empty()).then(|| v.clone())
    }
}

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

#[tonic::async_trait]
impl introspection_server::Introspection for Service {
    async fn plugins(&self, req: Request<PluginsRequest>) -> Result<Response<PluginsResponse>, Status> {
        let filters = req.into_inner().filters;
        let plugins = super::blocking(move || -> Result<Vec<_>, Status> {
            let filter = Filter::parse_all(&filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
            Ok(plugins().into_iter().filter(|p| filter.matches(&P(p))).collect())
        })
        .await??;
        Ok(Response::new(PluginsResponse { plugins }))
    }

    async fn server(&self, _: Request<()>) -> Result<Response<ServerResponse>, Status> {
        Ok(Response::new(ServerResponse { uuid: self.0.uuid.clone(), pid: u64::from(std::process::id()), pidns: pidns(), deprecations: Vec::new() }))
    }

    async fn plugin_info(&self, req: Request<PluginInfoRequest>) -> Result<Response<PluginInfoResponse>, Status> {
        let r = req.get_ref();
        let plugin = plugins().into_iter().find(|p| p.r#type == r.r#type && p.id == r.id).ok_or_else(|| Status::not_found(format!("plugin {}.{}: not found", r.r#type, r.id)))?;
        if r.r#type == "io.containerd.runtime.v2" && r.id == "task" {
            let extra = runtime_info(r.options.as_ref())?;
            return Ok(Response::new(PluginInfoResponse { plugin: Some(plugin), extra: Some(extra) }));
        }
        if r.options.is_some() {
            return Err(Status::invalid_argument(format!("plugin {}.{} takes no options", r.r#type, r.id)));
        }
        Ok(Response::new(PluginInfoResponse { plugin: Some(plugin), extra: None }))
    }
}

/// The task runtime's answer to `RuntimeInfo` (a `RuntimeRequest` in the
/// options): Kiri itself, with the runtime-spec features it honours, as a
/// shim's `-info` reports runc's. Only runtime names Kiri accepts.
fn runtime_info(options: Option<&prost_types::Any>) -> Result<prost_types::Any, Status> {
    use kiri_api_proto::containerd::types::{RuntimeInfo, RuntimeRequest, RuntimeVersion};
    use prost::Message;
    let req = match options {
        Some(a) if a.type_url.ends_with("containerd.types.RuntimeRequest") => RuntimeRequest::decode(a.value.as_slice()).map_err(|e| Status::invalid_argument(format!("runtime request: {e}")))?,
        Some(a) => return Err(Status::invalid_argument(format!("plugin io.containerd.runtime.v2.task: options of type {:?} are not a RuntimeRequest", a.type_url))),
        None => RuntimeRequest::default(),
    };
    let name = if req.runtime_path.is_empty() { super::containers::RUNTIMES[0].to_owned() } else { req.runtime_path.clone() };
    super::containers::check_runtime(&name).map_err(super::status)?;
    // What spec::lower accepts, no more: hooks are refused, so none listed.
    let features = serde_json::json!({
        "ociVersionMin": "1.0.0",
        "ociVersionMax": "1.2.1",
        "hooks": [],
        "mountOptions": ["bind", "rbind", "ro", "rro", "rw", "private", "rprivate", "slave", "rslave", "size", "mode", "nr_inodes", "noexec", "exec", "nosuid", "suid", "nodev", "dev"],
        "linux": {
            "namespaces": ["cgroup", "ipc", "mount", "network", "pid", "uts"],
            "capabilities": crate::daemon::api::CAPS.iter().map(|c| format!("CAP_{c}")).collect::<Vec<_>>(),
            "cgroup": {"v1": false, "v2": true, "systemd": false, "systemdUser": false},
            "seccomp": {"enabled": true},
            "apparmor": {"enabled": false},
            "selinux": {"enabled": false},
            "intelRdt": {"enabled": false},
            "mountExtensions": {"idmap": {"enabled": false}}
        },
        "annotations": {"io.kiri.runtime": "kiri"}
    });
    let info = RuntimeInfo {
        name,
        version: Some(RuntimeVersion { version: super::version::version(), revision: String::new() }),
        options: req.options,
        features: Some(prost_types::Any { type_url: "types.containerd.io/opencontainers/runtime-spec/1/features/Features".into(), value: features.to_string().into_bytes() }),
        annotations: Default::default(),
    };
    Ok(prost_types::Any { type_url: "containerd.types.RuntimeInfo".into(), value: info.encode_to_vec() })
}

/// The daemon's pid namespace inode on Linux, as containerd reports it.
fn pidns() -> u64 {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self/ns/pid").map(|m| m.ino()).unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_plugin_carries_an_init_error() {
        assert!(plugins().iter().all(|p| p.init_err.is_none()));
    }

    #[test]
    fn plugins_filter_by_type_and_id() {
        let f = |s: &str| {
            let f = Filter::parse_all(&[s]).unwrap();
            plugins().into_iter().filter(|p| f.matches(&P(p))).map(|p| p.id).collect::<Vec<_>>()
        };
        assert_eq!(f("type==io.containerd.grpc.v1,id==cri"), ["cri"]);
        assert_eq!(f("type==io.containerd.event.v1"), ["exchange"]);
        assert_eq!(f("id~=^name").len(), 1);
        assert_eq!(f("type==io.containerd.content.v1"), ["content"]);
        assert!(f("platforms==linux").is_empty(), "containerd does not filter on platforms");
    }
}

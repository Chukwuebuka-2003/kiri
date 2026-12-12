//! CRI pods (DESIGN.md 8.2): a record, and a namespace holder: an owned
//! engine container with no image that runs no program (the agent's own
//! pause, `run_flags::PAUSE`), holding the pod's network, IPC and UTS
//! namespaces (and PID, for pods that share it) for its containers.

use std::time::Duration;

use kiri_api_proto::runtime::v1 as pb;
use serde_json::json;
use tonic::Status;

use super::store::{self, PodRec};
use super::NS;
use crate::daemon::containerd::Ctx;
use crate::daemon::engine::{self, Owner, Spec};

fn invalid(m: impl Into<String>) -> Status {
    Status::invalid_argument(m.into())
}

fn key(id: &str) -> String {
    format!("{}{id}", engine::OWNED_KEY)
}

/// Whether a pod's holder runs.
pub fn holder_running(ctx: &Ctx, id: &str) -> bool {
    ctx.engine.with(&key(id), |c| c.status == engine::Status::Running).unwrap_or(false)
}

fn engine_err(e: engine::Error) -> Status {
    match e {
        engine::Error::NotFound(m) => Status::not_found(m),
        engine::Error::Conflict(m) => Status::failed_precondition(m),
        engine::Error::BadRequest(m) => Status::invalid_argument(m),
        engine::Error::Unauthorized(m) | engine::Error::Forbidden(m) => Status::permission_denied(m),
        engine::Error::Io(e) => Status::internal(e.to_string()),
    }
}

/// The holder's engine spec for a pod config.
/// Default cgroup parent for CRI pods when kubelet supplies none (Piece 3f-1b).
/// Keeps CRI pods out of `/sys/fs/cgroup/kiri`.
pub const DEFAULT_CGROUP_PARENT: &str = "/kiri-pods";

/// Validates `raw` as a cgroup parent path (or systemd `.slice` when the
/// systemd cgroup driver is active), returning the normalized cgroupfs parent
/// path. Defaults empty to `/kiri.slice/kiri-pods.slice` (systemd) or
/// [`DEFAULT_CGROUP_PARENT`] (cgroupfs).
#[allow(clippy::result_large_err)]
pub fn effective_cgroup_parent(raw: &str) -> Result<String, Status> {
    if crate::daemon::cgroups::systemd_driver_active() {
        crate::daemon::cgroups::parse_systemd_slice(raw).map(|(_, path)| path).map_err(invalid)
    } else if raw.is_empty() {
        Ok(DEFAULT_CGROUP_PARENT.to_owned())
    } else {
        crate::daemon::hostopts::normalize_cgroup_parent(raw).map_err(invalid)
    }
}

fn validate_port_mappings(
    mappings: &[pb::PortMapping],
    allow_sctp: bool,
) -> Result<Vec<crate::daemon::cni::CniPortMapping>, Status> {
    let mut out = Vec::new();
    for p in mappings {
        if p.host_port == 0 {
            continue;
        }
        let proto = match pb::Protocol::try_from(p.protocol) {
            Ok(pb::Protocol::Tcp) => "tcp",
            Ok(pb::Protocol::Udp) => "udp",
            Ok(pb::Protocol::Sctp) if allow_sctp => "sctp",
            _ => return Err(invalid("port mappings: only TCP and UDP are supported by Kiri")),
        };
        let (Ok(cp), Ok(hp)) = (u16::try_from(p.container_port), u16::try_from(p.host_port)) else {
            return Err(invalid(format!("port mapping {}:{}: out of range", p.host_port, p.container_port)));
        };
        if cp == 0 || hp == 0 {
            return Err(invalid(format!("port mapping {}:{}: out of range", p.host_port, p.container_port)));
        }
        if !p.host_ip.is_empty() && p.host_ip.parse::<std::net::IpAddr>().is_err() {
            return Err(invalid(format!("port mapping host IP {:?}: not an address", p.host_ip)));
        }
        out.push(crate::daemon::cni::CniPortMapping {
            host_port: hp,
            container_port: cp,
            protocol: proto,
            host_ip: p.host_ip.clone(),
        });
    }
    Ok(out)
}

fn holder_spec(
    id: &str,
    c: &pb::PodSandboxConfig,
    host_network: bool,
    host_pid: bool,
    host_ipc: bool,
    use_cni: bool,
) -> Result<(Spec, Vec<crate::daemon::cni::CniPortMapping>), Status> {
    let validated_ports = if !host_network {
        validate_port_mappings(&c.port_mappings, use_cni)?
    } else {
        Vec::new()
    };
    // Kiri's bridge DNAT is never used for CNI pods (design.md Q2); hostPorts
    // go exclusively through CNI runtimeConfig.portMappings.
    let ports = if use_cni {
        Vec::new()
    } else {
        validated_ports
            .iter()
            .map(|p| crate::daemon::ports::Binding {
                container_port: p.container_port,
                proto: p.protocol.into(),
                host_ip: p.host_ip.clone(),
                host_port: p.host_port,
            })
            .collect()
    };
    let dns = c.dns_config.clone().unwrap_or_default();
    let mut sysctls: serde_json::Map<String, serde_json::Value> = c.linux.as_ref().map(|l| l.sysctls.iter().map(|(k, v)| (k.clone(), json!(v))).collect()).unwrap_or_default();
    // Match containerd's CRI defaults (`enable_unprivileged_ports` and
    // `enable_unprivileged_icmp`) in pod network namespaces so non-root
    // containers with `allowPrivilegeEscalation: false` (e.g. distroless
    // CoreDNS binding port 53) work out of the box unless explicitly overridden.
    if !host_network {
        sysctls.entry("net.ipv4.ip_unprivileged_port_start".to_owned()).or_insert_with(|| json!("0"));
        sysctls.entry("net.ipv4.ping_group_range".to_owned()).or_insert_with(|| json!("0 2147483647"));
    }
    if c.hostname.len() > 63 {
        return Err(invalid("hostname: at most 63 characters"));
    }
    let cg_parent = effective_cgroup_parent(c.linux.as_ref().map_or("", |l| l.cgroup_parent.as_str()))?;
    let mut host_cfg = json!({"Sysctls": sysctls, "CgroupParent": cg_parent});
    if host_ipc {
        host_cfg["IpcMode"] = json!("host");
    }
    let userns_pod = if let Some(u) = c
        .linux
        .as_ref()
        .and_then(|l| l.security_context.as_ref())
        .and_then(|sc| sc.namespace_options.as_ref())
        .and_then(|n| n.userns_options.as_ref())
    {
        let (is_pod, uids, gids) = validate_userns_options(u, host_pid, host_ipc)?;
        if is_pod {
            host_cfg["UsernsMap"] = userns_map_json(&uids, &gids);
        }
        is_pod
    } else {
        false
    };
    // Pod sandbox holders get oom_score_adj = -998 (containerd's sandbox value,
    // design.md K7 / Piece 3f-2) so the pod anchor dies after its containers.
    #[cfg(target_os = "linux")]
    if crate::node::node_mode() {
        host_cfg["OomScoreAdj"] = json!(-998);
    }
    let spec = Spec {
        cmd: vec!["/pause".into()],
        // In a POD user namespace, uid/gid 0 is always mapped to an unprivileged
        // host UID and runs with 0 capabilities, whereas 65535 may lie outside
        // a narrower mapping length.
        user: if userns_pod { "0:0" } else { "65535:65535" }.into(),
        cwd: "/".into(),
        network_mode: if host_network { "host" } else if use_cni { "none" } else { "bridge" }.into(),
        pid_mode: if host_pid { "host" } else { "" }.into(),
        labels: json!({}),
        caps: 1u64 << 63,
        security_opt: vec!["no-new-privileges".into()],
        hostname: c.hostname.clone(),
        dns: dns.servers,
        dns_search: dns.searches,
        dns_options: dns.options,
        ports,
        host_opts: crate::daemon::hostopts::from_host(&host_cfg),
        log_config: crate::daemon::logfile::LogConfig { kind: "none".into(), ..Default::default() },
        owner: Some(Owner { namespace: NS.into(), id: id.to_owned() }),
        pause: true,
        ..Default::default()
    };
    // The same checks a Docker create gets (sysctls, above all).
    spec.guest_opts(host_network).map_err(|e| invalid(format!("pod config refused: {e:?}")))?;
    Ok((spec, validated_ports))
}

fn pod_rec(id: String, runtime_handler: String, c: &pb::PodSandboxConfig, md: &pb::PodSandboxMetadata, linux: &pb::LinuxPodSandboxConfig, nso: &pb::NamespaceOption) -> PodRec {
    PodRec {
        id,
        name: md.name.clone(),
        uid: md.uid.clone(),
        namespace: md.namespace.clone(),
        attempt: md.attempt,
        labels: c.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        annotations: c.annotations.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        created: store::now(),
        ready: false,
        ns: [nso.network, nso.pid, nso.ipc],
        target_id: nso.target_id.clone(),
        log_dir: c.log_directory.clone(),
        ip: String::new(),
        additional_ips: Vec::new(),
        creating: false,
        netns_path: String::new(),
        cni_pgid: 0,
        cni_pgid_starttime: 0,
        runtime_handler,
        hostname: c.hostname.clone(),
        cgroup_parent: linux.cgroup_parent.clone(),
        overhead: linux.overhead.as_ref().map(super::containers::record),
        resources: linux.resources.as_ref().map(super::containers::record),
        holder_spec: None,
        holder_cgroup: String::new(),
        userns_pod: false,
        userns_uids: Vec::new(),
        userns_gids: Vec::new(),
    }
}

#[cfg(target_os = "linux")]
fn cni_status_err(op: &str, e: crate::daemon::cni::verbs::VerbError) -> Status {
    if e.is_cancelled() {
        Status::cancelled(format!("CNI {op}: {e}"))
    } else if e.is_try_again_later() {
        Status::unavailable(format!("CNI {op}: {e}"))
    } else {
        Status::failed_precondition(format!("CNI {op}: {e}"))
    }
}

fn is_cancelled(cancel: Option<&std::sync::atomic::AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
}

/// RunPodSandbox with cooperative gRPC cancellation: if `cancel` fires while
/// CNI ADD or holder startup is in flight, Kiri aborts, runs CNI DEL / keeper
/// teardown, and releases the reserved sandbox name so kubelet's retry never
/// deadlocks with `AlreadyExists ("is reserved")`.
#[allow(clippy::result_large_err)]
pub fn run(
    ctx: &Ctx,
    r: pb::RunPodSandboxRequest,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<String, Status> {
    if is_cancelled(cancel) {
        return Err(Status::cancelled("RunPodSandbox cancelled"));
    }
    if !matches!(r.runtime_handler.as_str(), "" | "runc") {
        return Err(Status::not_found(format!("no runtime for {:?} is configured", r.runtime_handler)));
    }
    let c = r.config.ok_or_else(|| invalid("pod sandbox config is required"))?;
    let md = c.metadata.clone().ok_or_else(|| invalid("sandbox config must include metadata"))?;
    if md.name.is_empty() {
        return Err(invalid("sandbox metadata must include a name"));
    }
    if c.windows.is_some() {
        return Err(invalid("Kiri runs Linux pods: windows settings are not accepted"));
    }
    let linux = c.linux.clone().unwrap_or_default();
    let sc = linux.security_context.clone().unwrap_or_default();
    let nso = sc.namespace_options.clone().unwrap_or_default();
    let host_network = nso.network == pb::NamespaceMode::Node as i32;
    let host_pid = nso.pid == pb::NamespaceMode::Node as i32;
    let host_ipc = nso.ipc == pb::NamespaceMode::Node as i32;
    let (userns_pod, userns_uids, userns_gids) = match &nso.userns_options {
        Some(u) => {
            let parsed = validate_userns_options(u, host_pid, host_ipc)?;
            if parsed.0 && !super::supports_user_namespaces() {
                return Err(invalid("user namespaces are not supported on this host"));
            }
            parsed
        }
        None => (false, Vec::new(), Vec::new()),
    };
    if !c.log_directory.is_empty() {
        super::containers::validate_cri_log_dir(&c.log_directory)?;
    }
    let mut selinux_opts = Vec::new();
    if let Some(se) = &sc.selinux_options {
        for (field, val) in [("user", &se.user), ("role", &se.role), ("type", &se.r#type)] {
            if !val.is_empty() {
                crate::daemon::selinux::validate_ident(field, val)
                    .map_err(|e| invalid(format!("selinux options: {e}")))?;
                selinux_opts.push(format!("label={field}:{val}"));
            }
        }
        if !se.level.is_empty() {
            crate::daemon::selinux::validate_level(&se.level)
                .map_err(|e| invalid(format!("selinux options: {e}")))?;
            selinux_opts.push(format!("label=level:{}", se.level));
        }
        crate::daemon::selinux::validate_cri_options(&se.user, &se.role, &se.r#type, &se.level)
            .map_err(|e| invalid(format!("selinux options: {e}")))?;
    }
    #[cfg(target_os = "linux")]
    let is_node = crate::node::node_mode();
    #[cfg(not(target_os = "linux"))]
    let is_node = false;
    let use_cni = is_node && !host_network;

    let id = engine::random_hex(32);
    let cg_parent = effective_cgroup_parent(&linux.cgroup_parent)?;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let (mut spec, cni_ports) = holder_spec(&id, &c, host_network, host_pid, host_ipc, use_cni)?;
    spec.security_opt.extend(selinux_opts);
    #[cfg(not(target_os = "linux"))]
    let _ = &cni_ports;

    // Validate CNI_ARGS and runtimeConfig up front before reserving or creating anything.
    #[cfg(target_os = "linux")]
    let cni_setup = if use_cni {
        let cni = ctx
            .cri
            .cni
            .clone()
            .ok_or_else(|| Status::failed_precondition("CNI is not configured on this node"))?;
        let cni_args = crate::daemon::cni::exec::PodArgs {
            namespace: md.namespace.clone(),
            name: md.name.clone(),
            container_id: id.clone(),
            uid: md.uid.clone(),
        }
        .to_cni_args_checked()
        .map_err(invalid)?;
        let dns = c.dns_config.clone().unwrap_or_default();
        let runtime_config = crate::daemon::cni::build_runtime_config(
            &cni_ports,
            &c.annotations,
            &dns.servers,
            &dns.searches,
            &dns.options,
            &cg_parent,
        )
        .map_err(invalid)?;
        let pin_path = crate::daemon::netns::pod_pin_path(&id).to_string_lossy().into_owned();
        Some((cni, cni_args, runtime_config, pin_path))
    } else {
        None
    };

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut rec = pod_rec(id.clone(), r.runtime_handler.clone(), &c, &md, &linux, &nso);
    rec.userns_pod = userns_pod;
    rec.userns_uids = userns_uids;
    rec.userns_gids = userns_gids;
    #[cfg(target_os = "linux")]
    if is_node {
        rec.creating = true;
        if let Some((_, _, _, ref pin_path)) = cni_setup {
            rec.netns_path = pin_path.clone();
        }
    }

    // Step 1: Reserve name & persist CREATING record (design.md Q2).
    ctx.cri.store.mutate(|recs| {
        if recs.pods.len() >= store::MAX_PODS {
            return Err(Status::resource_exhausted(format!("at most {} pods", store::MAX_PODS)));
        }
        if recs.pods.values().any(|p| p.name == rec.name && p.namespace == rec.namespace && p.uid == rec.uid && p.attempt == rec.attempt) {
            return Err(Status::already_exists(format!("pod name {:?} (namespace {:?}, uid {:?}, attempt {}) is reserved", rec.name, rec.namespace, rec.uid, rec.attempt)));
        }
        recs.pods.insert(id.clone(), rec);
        Ok(())
    })?;
    let holder_cg = crate::daemon::cgroups::container_cgroup_path(&cg_parent, &id);
    ctx.cgroups.register(&id, &holder_cg);
    if is_cancelled(cancel) {
        ctx.cgroups.unregister(&id);
        let _ = ctx.cri.store.mutate(|recs| {
            recs.pods.remove(&id);
            Ok(())
        });
        return Err(Status::cancelled("RunPodSandbox cancelled"));
    }

    #[cfg(target_os = "linux")]
    let (link_id, keeper_started, cni_ips) = if is_node {
        // Step 2: Start the pod's keeper.
        let (lid, klink, _rec) = match ctx.keepers.start_for_pod(&ctx.engine, &id, &cg_parent) {
            Ok(v) => v,
            Err(e) => {
                ctx.cgroups.unregister(&id);
                let _ = ctx.cri.store.mutate(|recs| {
                    recs.pods.remove(&id);
                    Ok(())
                });
                return Err(Status::failed_precondition(format!("pod keeper: {e}")));
            }
        };
        spec.pod_id = Some(id.clone());

        let cni_ips = if let Some((cni, cni_args, runtime_config, _expected_pin)) = &cni_setup {
            // Step 3: Pin pod netns via keeper.
            let (raw_pin_path, _ino) = match klink.netns_pin(Duration::from_secs(10)) {
                Ok(v) => v,
                Err(e) => {
                    ctx.cgroups.unregister(&id);
                    let _ = ctx.keepers.stop_for_pod(&ctx.engine, &id);
                    let _ = ctx.cri.store.mutate(|recs| {
                        recs.pods.remove(&id);
                        Ok(())
                    });
                    return Err(Status::failed_precondition(format!("pod netns pin: {e}")));
                }
            };
            let pin_path = crate::daemon::netns::cni_netns_path(&raw_pin_path);
            let _ = ctx.cri.store.mutate(|recs| {
                if let Some(p) = recs.pods.get_mut(&id) {
                    p.netns_path = pin_path.clone();
                }
                Ok(())
            });

            // Step 4: Run CNI ADD, recording the plugin's pgid + starttime in CREATING.
            let add_req = crate::daemon::cni::verbs::AddRequest {
                container_id: id.clone(),
                netns: pin_path.clone(),
                ifname: crate::daemon::cni::verbs::DEFAULT_IFNAME.to_owned(),
                cni_args: cni_args.clone(),
                runtime_config: runtime_config.clone(),
            };
            let on_spawn = |pgid: u32| {
                let st = crate::daemon::keepers::proc_starttime(pgid).unwrap_or(0);
                let _ = ctx.cri.store.mutate(|recs| {
                    if let Some(p) = recs.pods.get_mut(&id) {
                        p.cni_pgid = pgid;
                        p.cni_pgid_starttime = st;
                    }
                    Ok(())
                });
            };
            let add_res = cni.add_pod_cancellable(&add_req, Some(&on_spawn), cancel);
            // Clear pgid once ADD finishes.
            let _ = ctx.cri.store.mutate(|recs| {
                if let Some(p) = recs.pods.get_mut(&id) {
                    p.cni_pgid = 0;
                    p.cni_pgid_starttime = 0;
                }
                Ok(())
            });

            let rollback_cni = |run_del: bool| {
                if run_del {
                    let _ = cni.del_pod(&id, &pin_path, cni_args, runtime_config);
                }
                let _ = klink.netns_unpin(Duration::from_secs(5));
                let _ = crate::daemon::netns::unpin_verified(std::path::Path::new(&pin_path));
                let _ = cni.remove_cache(&id);
                ctx.cgroups.unregister(&id);
                let _ = ctx.keepers.stop_for_pod(&ctx.engine, &id);
                let _ = ctx.cri.store.mutate(|recs| {
                    recs.pods.remove(&id);
                    Ok(())
                });
            };

            let (net, raw_res) = match add_res {
                Ok(v) => v,
                Err(e) => {
                    // Best-effort DEL in case an earlier plugin in a chain succeeded.
                    let run_del = !matches!(e, crate::daemon::cni::verbs::VerbError::Config(_));
                    rollback_cni(run_del);
                    return Err(cni_status_err("ADD", e));
                }
            };

            if !cni_ports.is_empty() && !crate::daemon::cni::supports_port_mappings(&net) {
                crate::diag::warn!(
                    "CNI network does not declare portMappings capability; hostPorts ignored",
                    pod = id.as_str(),
                    network = net.conf.name.as_str()
                );
            }

            // Step 5: Cache the raw CNI result before starting the holder.
            if let Err(e) = cni.cache_pod(&id, &net, &add_req, &raw_res) {
                rollback_cni(true);
                return Err(Status::internal(format!("cache CNI result: {e}")));
            }

            // Pick primary and additional IPs with go-cni's rule (m6).
            let ips = match raw_res.select_ips(crate::daemon::cni::verbs::DEFAULT_IFNAME) {
                Ok(ips) => ips,
                Err(e) => {
                    rollback_cni(true);
                    return Err(Status::failed_precondition(format!("CNI IP selection: {e}")));
                }
            };

            spec.netns_path = Some(pin_path);
            spec.network_mode = "none".into();
            if !spec.hostname.is_empty() {
                for addr in ips.all() {
                    spec.extra_hosts.push(format!("{addr}\t{}", spec.hostname));
                }
            }
            Some(ips)
        } else {
            None
        };
        (lid, true, cni_ips)
    } else {
        (crate::daemon::vmlink::LinkId::AGENT, false, None)
    };
    #[cfg(not(target_os = "linux"))]
    let link_id = crate::daemon::vmlink::LinkId::AGENT;

    // Step 6: Persist holder Spec & cgroup for restart adoption (Piece 3r-1),
    // then start the holder on its link (inside the pinned netns for CNI pods).
    let rollback_after_cni = || {
        let _ = ctx.engine.kill(&key(&id), 9);
        let _ = ctx.engine.forget_owned(&id);
        ctx.cgroups.unregister(&id);
        #[cfg(target_os = "linux")]
        if keeper_started {
            if let Some((cni, cni_args, runtime_config, pin_path)) = &cni_setup {
                let _ = cni.del_pod(&id, pin_path, cni_args, runtime_config);
                if let Some(klink) = ctx.keepers.link(&id) {
                    let _ = klink.netns_unpin(Duration::from_secs(5));
                }
                let _ = crate::daemon::netns::unpin_verified(std::path::Path::new(pin_path));
                let _ = cni.remove_cache(&id);
            }
            let _ = ctx.keepers.stop_for_pod(&ctx.engine, &id);
            ctx.keepers.remove_pod_roots(&id);
        } else {
            ctx.engine.remove_writable(&id);
        }
        #[cfg(not(target_os = "linux"))]
        ctx.engine.remove_writable(&id);
        let _ = ctx.cri.store.mutate(|recs| {
            recs.pods.remove(&id);
            Ok(())
        });
    };
    if is_cancelled(cancel) {
        rollback_after_cni();
        return Err(Status::cancelled("RunPodSandbox cancelled"));
    }
    let _ = ctx.cri.store.mutate(|recs| {
        if let Some(p) = recs.pods.get_mut(&id) {
            p.holder_spec = Some(spec.clone());
            p.holder_cgroup = holder_cg.clone();
        }
        Ok(())
    });
    let started = ctx.engine.create_owned_on_link(&id, spec, Vec::new(), link_id).and_then(|()| ctx.engine.start_owned(&id));
    if let Err(e) = started {
        rollback_after_cni();
        return Err(match e {
            engine::Error::Io(e) => Status::failed_precondition(format!("pod sandbox: {e}")),
            e => engine_err(e),
        });
    }
    if is_cancelled(cancel) {
        rollback_after_cni();
        return Err(Status::cancelled("RunPodSandbox cancelled"));
    }

    // Step 7 & 8: Record IPs and mark ready.
    #[cfg(target_os = "linux")]
    let (ip, additional_ips) = if host_network {
        (String::new(), Vec::new())
    } else if let Some(ips) = cni_ips {
        (ips.primary.unwrap_or_default(), ips.additional)
    } else {
        (
            ctx.engine.with(&key(&id), |c| c.ip.map(|a| std::net::Ipv4Addr::from(a).to_string())).ok().flatten().unwrap_or_default(),
            Vec::new(),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (ip, additional_ips) = (
        ctx.engine.with(&key(&id), |c| c.ip.map(|a| std::net::Ipv4Addr::from(a).to_string())).ok().flatten().unwrap_or_default(),
        Vec::new(),
    );

    ctx.cri.store.mutate(|recs| {
        if let Some(p) = recs.pods.get_mut(&id) {
            p.ready = true;
            p.creating = false;
            p.cni_pgid = 0;
            p.cni_pgid_starttime = 0;
            p.ip = ip;
            p.additional_ips = additional_ips;
        }
        Ok(())
    })?;
    Ok(id)
}

/// StopPodSandbox: kills its containers and holder, then in node mode runs
/// CNI DEL from cache (keeping cache on failure for kubelet retry), unpins
/// netns, deletes cache, and stops the pod's keeper. Idempotent.
#[allow(clippy::result_large_err)]
pub fn stop(ctx: &Ctx, id: &str) -> Result<(), Status> {
    let pod = {
        let recs = ctx.cri.store.lock();
        match store::resolve(&recs.pods, id) {
            Some(k) => recs.pods[k].clone(),
            None => return Ok(()),
        }
    };
    let members: Vec<String> = ctx.cri.store.lock().containers.values().filter(|c| c.pod == pod.id).map(|c| c.id.clone()).collect();
    for c in members {
        super::containers::stop(ctx, &c, 0)?;
    }
    if holder_running(ctx, &pod.id) {
        ctx.engine.stop(&key(&pod.id), Duration::from_secs(2)).map_err(engine_err)?;
    }
    #[cfg(target_os = "linux")]
    if crate::node::node_mode() {
        if !pod.host_network() {
            if let Some(cni) = &ctx.cri.cni {
                let pin_path = if !pod.netns_path.is_empty() {
                    pod.netns_path.clone()
                } else {
                    crate::daemon::netns::pod_pin_path(&pod.id).to_string_lossy().into_owned()
                };
                let has_cache = cni.has_cache(&pod.id);
                let has_pin = crate::daemon::netns::is_verified_pin(std::path::Path::new(&pin_path));
                if pod.ready || pod.creating || has_cache || has_pin {
                    let cni_args = crate::daemon::cni::exec::PodArgs {
                        namespace: pod.namespace.clone(),
                        name: pod.name.clone(),
                        container_id: pod.id.clone(),
                        uid: pod.uid.clone(),
                    }
                    .to_cni_args();
                    if let Err(e) = cni.del_pod(&pod.id, &pin_path, &cni_args, &serde_json::Value::Null) {
                        // Keep cache on DEL failure so kubelet can retry (design.md Q2).
                        return Err(if e.is_try_again_later() {
                            Status::unavailable(format!("CNI DEL: {e}"))
                        } else {
                            Status::internal(format!("CNI DEL: {e}"))
                        });
                    }
                    if let Some(klink) = ctx.keepers.link(&pod.id) {
                        let _ = klink.netns_unpin(Duration::from_secs(5));
                    }
                    let _ = crate::daemon::netns::unpin_verified(std::path::Path::new(&pin_path));
                    let _ = cni.remove_cache(&pod.id);
                }
            }
        }
        let _ = ctx.keepers.stop_for_pod(&ctx.engine, &pod.id);
        ctx.engine.mark_owned_dead(&pod.id, 137);
    }
    ctx.cgroups.unregister(&pod.id);
    ctx.cri.store.mutate(|recs| {
        if let Some(p) = recs.pods.get_mut(&pod.id) {
            p.ready = false;
            p.creating = false;
            p.cni_pgid = 0;
            p.cni_pgid_starttime = 0;
        }
        Ok(())
    })
}

/// RemovePodSandbox: stops it, removes its containers and its holder.
#[allow(clippy::result_large_err)]
pub fn remove(ctx: &Ctx, id: &str) -> Result<(), Status> {
    let pod = {
        let recs = ctx.cri.store.lock();
        match store::resolve(&recs.pods, id) {
            Some(k) => recs.pods[k].clone(),
            None => return Ok(()),
        }
    };
    stop(ctx, &pod.id)?;
    let members: Vec<String> = ctx.cri.store.lock().containers.values().filter(|c| c.pod == pod.id).map(|c| c.id.clone()).collect();
    for c in members {
        super::containers::remove(ctx, &c)?;
    }
    // Its exit is being recorded: a moment.
    for _ in 0..200 {
        if ctx.engine.forget_owned(&pod.id).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    ctx.engine.forget_owned(&pod.id).map_err(engine_err)?;
    #[cfg(target_os = "linux")]
    if crate::node::node_mode() {
        // Piece 3o-3: pod roots live under /var/lib/kiri/pods/<pod-id>/; never
        // send a pod holder's Remove to the node agent.
        ctx.keepers.remove_pod_roots(&pod.id);
    } else {
        ctx.engine.remove_writable(&pod.id);
    }
    #[cfg(not(target_os = "linux"))]
    ctx.engine.remove_writable(&pod.id);
    ctx.cri.store.mutate(|recs| {
        recs.pods.remove(&pod.id);
        Ok(())
    })
}

fn state(ctx: &Ctx, p: &PodRec) -> i32 {
    if ctx.keepers.is_silent_for_not_ready(&p.id) {
        return pb::PodSandboxState::SandboxNotready as i32;
    }
    #[cfg(target_os = "linux")]
    if p.ready && ctx.keepers.pending_pod_ids().contains(&p.id) {
        // Pending live keeper (< 2 min): answer from cri.json while re-attaching (K6).
        return pb::PodSandboxState::SandboxReady as i32;
    }
    if p.ready && holder_running(ctx, &p.id) { pb::PodSandboxState::SandboxReady as i32 } else { pb::PodSandboxState::SandboxNotready as i32 }
}

fn metadata(p: &PodRec) -> pb::PodSandboxMetadata {
    pb::PodSandboxMetadata { name: p.name.clone(), uid: p.uid.clone(), namespace: p.namespace.clone(), attempt: p.attempt }
}

pub fn status_pb(ctx: &Ctx, p: &PodRec) -> pb::PodSandboxStatus {
    let ready = state(ctx, p);
    pb::PodSandboxStatus {
        id: p.id.clone(),
        metadata: Some(metadata(p)),
        state: ready,
        created_at: p.created,
        network: Some(pb::PodSandboxNetworkStatus {
            ip: if p.host_network() { String::new() } else { p.ip.clone() },
            additional_ips: if p.host_network() {
                Vec::new()
            } else {
                p.additional_ips.iter().map(|ip| pb::PodIp { ip: ip.clone() }).collect()
            },
        }),
        linux: Some(pb::LinuxPodSandboxStatus {
            namespaces: Some(pb::Namespace {
                options: Some(pb::NamespaceOption {
                    network: p.ns[0],
                    pid: p.ns[1],
                    ipc: p.ns[2],
                    target_id: p.target_id.clone(),
                    userns_options: p.userns_pod.then(|| pb::UserNamespace {
                        mode: pb::NamespaceMode::Pod as i32,
                        uids: p
                            .userns_uids
                            .iter()
                            .map(|m| pb::IdMapping { container_id: m.container_id, host_id: m.host_id, length: m.length })
                            .collect(),
                        gids: p
                            .userns_gids
                            .iter()
                            .map(|m| pb::IdMapping { container_id: m.container_id, host_id: m.host_id, length: m.length })
                            .collect(),
                    }),
                }),
            }),
        }),
        labels: p.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        annotations: p.annotations.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        runtime_handler: p.runtime_handler.clone(),
    }
}

/// Validates CRI `UserNamespace` options (`mode`, `uids`, `gids`) per KEP-127.
#[allow(clippy::result_large_err)]
pub(super) fn validate_userns_options(
    u: &pb::UserNamespace,
    host_pid: bool,
    host_ipc: bool,
) -> Result<(bool, Vec<store::IdMapping>, Vec<store::IdMapping>), Status> {
    match pb::NamespaceMode::try_from(u.mode) {
        Ok(pb::NamespaceMode::Node) => {
            if !u.uids.is_empty() || !u.gids.is_empty() {
                return Err(invalid("userns_options: uids/gids must be empty when mode is NODE"));
            }
            Ok((false, Vec::new(), Vec::new()))
        }
        Ok(pb::NamespaceMode::Pod) => {
            if host_pid || host_ipc {
                return Err(invalid("userns_options: POD user namespace cannot be combined with hostPID or hostIPC"));
            }
            let uids = validate_id_mappings(&u.uids, "uids")?;
            let gids = validate_id_mappings(&u.gids, "gids")?;
            Ok((true, uids, gids))
        }
        _ => Err(invalid("userns_options: mode must be POD or NODE")),
    }
}

#[allow(clippy::result_large_err)]
pub(super) fn validate_id_mappings(raw: &[pb::IdMapping], what: &str) -> Result<Vec<store::IdMapping>, Status> {
    if raw.is_empty() {
        return Err(invalid(format!("userns_options.{what}: at least one mapping is required")));
    }
    if raw.len() > 340 {
        return Err(invalid(format!("userns_options.{what}: too many mappings")));
    }
    let mut out: Vec<store::IdMapping> = Vec::with_capacity(raw.len());
    let mut covers_zero = false;
    for m in raw {
        if m.length == 0 {
            return Err(invalid(format!("userns_options.{what}: mapping length must be > 0")));
        }
        let Some(c_end) = m.container_id.checked_add(m.length) else {
            return Err(invalid(format!("userns_options.{what}: container_id + length overflows u32")));
        };
        let Some(h_end) = m.host_id.checked_add(m.length) else {
            return Err(invalid(format!("userns_options.{what}: host_id + length overflows u32")));
        };
        if m.container_id == 0 {
            covers_zero = true;
        }
        for prev in &out {
            let p_c_end = prev.container_id + prev.length;
            let p_h_end = prev.host_id + prev.length;
            if m.container_id < p_c_end && prev.container_id < c_end {
                return Err(invalid(format!("userns_options.{what}: overlapping container_id ranges")));
            }
            if m.host_id < p_h_end && prev.host_id < h_end {
                return Err(invalid(format!("userns_options.{what}: overlapping host_id ranges")));
            }
        }
        out.push(store::IdMapping {
            container_id: m.container_id,
            host_id: m.host_id,
            length: m.length,
        });
    }
    if !covers_zero {
        return Err(invalid(format!("userns_options.{what}: mappings must include container_id 0")));
    }
    Ok(out)
}

pub(super) fn userns_map_json(uids: &[store::IdMapping], gids: &[store::IdMapping]) -> serde_json::Value {
    let enc = |list: &[store::IdMapping]| {
        list.iter()
            .map(|m| json!([m.container_id, m.host_id, m.length]))
            .collect::<Vec<_>>()
    };
    json!({"uids": enc(uids), "gids": enc(gids)})
}

/// CRI `LinuxContainerResources` as containerd's verbose PodSandboxStatus
/// info JSON encodes it (snake_case CRI field names, zero/empty omitted).
fn cri_linux_resources(r: &store::Resources) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    if r.cpu_period != 0 {
        m.insert("cpu_period".into(), json!(r.cpu_period));
    }
    if r.cpu_quota != 0 {
        m.insert("cpu_quota".into(), json!(r.cpu_quota));
    }
    if r.cpu_shares != 0 {
        m.insert("cpu_shares".into(), json!(r.cpu_shares));
    }
    if r.memory != 0 {
        m.insert("memory_limit_in_bytes".into(), json!(r.memory));
    }
    if r.oom_score_adj != 0 {
        m.insert("oom_score_adj".into(), json!(r.oom_score_adj));
    }
    if !r.cpuset_cpus.is_empty() {
        m.insert("cpuset_cpus".into(), json!(r.cpuset_cpus));
    }
    if !r.cpuset_mems.is_empty() {
        m.insert("cpuset_mems".into(), json!(r.cpuset_mems));
    }
    if !r.hugepage_limits.is_empty() {
        m.insert("hugepage_limits".into(), json!(r.hugepage_limits));
    }
    if !r.unified.is_empty() {
        m.insert("unified".into(), json!(r.unified));
    }
    if r.memory_swap != 0 {
        m.insert("memory_swap_limit_in_bytes".into(), json!(r.memory_swap));
    }
    serde_json::Value::Object(m)
}

fn verbose_info(p: &PodRec, pid: u32, running: bool) -> serde_json::Value {
    let mut v = json!({
        "pid": pid,
        "processStatus": if running { "running" } else { "stopped" },
        "netNamespaceClosed": !running,
        "runtimeHandler": p.runtime_handler,
        "config": {"metadata": {"name": p.name, "uid": p.uid, "namespace": p.namespace, "attempt": p.attempt}, "hostname": p.hostname, "log_directory": p.log_dir},
    });
    let obj = v.as_object_mut().expect("object");
    if let Some(r) = &p.overhead {
        obj.insert("overhead".into(), json!({"linux": cri_linux_resources(r)}));
    }
    if let Some(r) = &p.resources {
        obj.insert("resources".into(), json!({"linux": cri_linux_resources(r)}));
    }
    v
}

/// PodSandboxStatus.
#[allow(clippy::result_large_err)]
pub fn status(ctx: &Ctx, id: &str, verbose: bool) -> Result<pb::PodSandboxStatusResponse, Status> {
    let p = {
        let recs = ctx.cri.store.lock();
        let k = store::resolve(&recs.pods, id).ok_or_else(|| Status::not_found(format!("sandbox {id:?} not found")))?;
        recs.pods[k].clone()
    };
    let mut info = std::collections::HashMap::new();
    if verbose {
        let pid = ctx.engine.with(&key(&p.id), |c| c.pid).unwrap_or(0);
        let running = holder_running(ctx, &p.id);
        info.insert("info".to_owned(), verbose_info(&p, pid, running).to_string());
    }
    Ok(pb::PodSandboxStatusResponse { status: Some(status_pb(ctx, &p)), info, containers_statuses: Vec::new(), timestamp: store::now() })
}

/// ListPodSandbox.
pub fn list(ctx: &Ctx, f: Option<pb::PodSandboxFilter>) -> Vec<pb::PodSandbox> {
    let pods: Vec<PodRec> = ctx.cri.store.lock().pods.values().cloned().collect();
    pods.iter()
        .filter_map(|p| {
            let st = state(ctx, p);
            let keep = f.as_ref().is_none_or(|f| (f.id.is_empty() || p.id.starts_with(&f.id)) && f.state.as_ref().is_none_or(|s| s.state == st) && store::selects(&p.labels, &f.label_selector));
            keep.then(|| pb::PodSandbox {
                id: p.id.clone(),
                metadata: Some(metadata(p)),
                state: st,
                created_at: p.created,
                labels: p.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                annotations: p.annotations.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                runtime_handler: p.runtime_handler.clone(),
            })
        })
        .collect()
}

/// UpdatePodSandboxResources: in Kubernetes 1.36 and 1.37
/// (`pkg/kubelet/kuberuntime/kuberuntime_manager.go` and
/// `kuberuntime_container.go`), the kubelet calls this first, before setting
/// the pod cgroup, and rejects the resize on any error except Unimplemented
/// (calling again to roll back if setting the cgroup fails). Kiri records
/// what it was given and answers OK.
#[allow(clippy::result_large_err)]
pub fn update_resources(ctx: &Ctx, r: &pb::UpdatePodSandboxResourcesRequest) -> Result<(), Status> {
    ctx.cri.store.mutate(|recs| record_resources(recs, r))
}

#[allow(clippy::result_large_err)]
fn record_resources(recs: &mut store::Records, r: &pb::UpdatePodSandboxResourcesRequest) -> Result<(), Status> {
    let id = r.pod_sandbox_id.as_str();
    let k = store::resolve(&recs.pods, id).map(str::to_owned);
    let Some(p) = k.and_then(|k| recs.pods.get_mut(&k)) else { return Err(Status::not_found(format!("sandbox {id:?} not found"))) };
    p.overhead = r.overhead.as_ref().map(super::containers::record);
    p.resources = r.resources.as_ref().map(super::containers::record);
    Ok(())
}

/// PodSandboxStats: its containers', and the holder's network.
#[allow(clippy::result_large_err)]
pub fn stats(ctx: &Ctx, id: &str) -> Result<pb::PodSandboxStats, Status> {
    let p = {
        let recs = ctx.cri.store.lock();
        let k = store::resolve(&recs.pods, id).ok_or_else(|| Status::not_found(format!("sandbox {id:?} not found")))?;
        recs.pods[k].clone()
    };
    Ok(stats_of(ctx, &p))
}

fn stats_of(ctx: &Ctx, p: &PodRec) -> pb::PodSandboxStats {
    let members: Vec<store::CtrRec> = ctx.cri.store.lock().containers.values().filter(|c| c.pod == p.id && c.state == store::RUNNING).cloned().collect();
    let containers: Vec<pb::ContainerStats> = members.iter().map(|c| super::containers::stats_of(ctx, c)).collect();
    let ts = store::now();
    let sum = |f: &dyn Fn(&pb::ContainerStats) -> Option<u64>| containers.iter().filter_map(f).sum::<u64>();
    let cpu = sum(&|c| c.cpu.as_ref().and_then(|x| x.usage_core_nano_seconds.as_ref()).map(|v| v.value));
    let ws = sum(&|c| c.memory.as_ref().and_then(|x| x.working_set_bytes.as_ref()).map(|v| v.value));
    let usage = sum(&|c| c.memory.as_ref().and_then(|x| x.usage_bytes.as_ref()).map(|v| v.value));
    let net = ctx.engine.stats(&key(&p.id)).ok().map(|s| s.2);
    let u = |v: u64| Some(pb::UInt64Value { value: v });
    pb::PodSandboxStats {
        attributes: Some(pb::PodSandboxAttributes {
            id: p.id.clone(),
            metadata: Some(metadata(p)),
            labels: p.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            annotations: p.annotations.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        }),
        linux: Some(pb::LinuxPodSandboxStats {
            cpu: Some(pb::CpuUsage { timestamp: ts, usage_core_nano_seconds: u(cpu), usage_nano_cores: None, psi: None }),
            memory: Some(pb::MemoryUsage { timestamp: ts, working_set_bytes: u(ws), usage_bytes: u(usage), rss_bytes: u(ws), ..Default::default() }),
            network: net.map(|n| pb::NetworkUsage {
                timestamp: ts,
                default_interface: Some(pb::NetworkInterfaceUsage { name: "eth0".into(), rx_bytes: u(n.rx_bytes), rx_errors: u(0), tx_bytes: u(n.tx_bytes), tx_errors: u(0) }),
                interfaces: Vec::new(),
            }),
            process: Some(pb::ProcessUsage { timestamp: ts, process_count: u(net.map_or(0, |n| n.pids as u64) + containers.len() as u64) }),
            containers,
            io: None,
        }),
        windows: None,
    }
}

/// ListPodSandboxStats.
pub fn list_stats(ctx: &Ctx, f: Option<pb::PodSandboxStatsFilter>) -> Vec<pb::PodSandboxStats> {
    let pods: Vec<PodRec> = ctx.cri.store.lock().pods.values().filter(|p| p.ready).cloned().collect();
    pods.iter().filter(|p| f.as_ref().is_none_or(|f| (f.id.is_empty() || p.id.starts_with(&f.id)) && store::selects(&p.labels, &f.label_selector))).map(|p| stats_of(ctx, p)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(id: &str, shares: i64) -> pb::UpdatePodSandboxResourcesRequest {
        let res = |shares| pb::LinuxContainerResources { cpu_period: 100_000, cpu_quota: 50_000, cpu_shares: shares, memory_limit_in_bytes: 1 << 28, ..Default::default() };
        pb::UpdatePodSandboxResourcesRequest { pod_sandbox_id: id.into(), overhead: Some(res(16)), resources: Some(res(shares)) }
    }

    #[test]
    fn update_resources_records_them_on_the_pod() {
        let dir = std::env::temp_dir().join(format!("kiri-cri-podres-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = store::Store::open(&dir);
        s.mutate(|r| {
            r.pods.insert("p1abc".into(), PodRec { id: "p1abc".into(), ready: true, ..Default::default() });
            Ok(())
        })
        .unwrap();
        s.mutate(|r| record_resources(r, &req("p1abc", 512))).unwrap();
        // A prefix names the pod, as for the other pod calls; the newest wins.
        s.mutate(|r| record_resources(r, &req("p1", 1024))).unwrap();
        drop(s);
        // Kept across a restart.
        let s = store::Store::open(&dir);
        let r = s.lock();
        let p = &r.pods["p1abc"];
        assert_eq!(p.resources.as_ref().map(|x| (x.cpu_period, x.cpu_quota, x.cpu_shares, x.memory)), Some((100_000, 50_000, 1024, 1 << 28)));
        assert_eq!(p.overhead.as_ref().map(|x| x.cpu_shares), Some(16));
        drop(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_resources_of_no_pod_is_not_found() {
        let mut r = store::Records::default();
        r.pods.insert("p1".into(), PodRec { id: "p1".into(), ..Default::default() });
        r.pods.insert("p2".into(), PodRec { id: "p2".into(), ..Default::default() });
        for id in ["", "nope", "p"] {
            assert_eq!(record_resources(&mut r, &req(id, 2)).unwrap_err().code(), tonic::Code::NotFound, "{id:?}");
        }
        assert!(r.pods.values().all(|p| p.resources.is_none() && p.overhead.is_none()));
    }

    #[test]
    fn verbose_info_matches_containerd_layout_and_omits_unset() {
        let empty = PodRec { id: "p1".into(), name: "n".into(), ..Default::default() };
        let v = verbose_info(&empty, 42, true);
        assert!(v.get("overhead").is_none(), "unset overhead must be omitted: {v}");
        assert!(v.get("resources").is_none(), "unset resources must be omitted: {v}");

        let mut r = store::Records::default();
        r.pods.insert("p1".into(), empty);
        let upd = pb::UpdatePodSandboxResourcesRequest {
            pod_sandbox_id: "p1".into(),
            overhead: Some(pb::LinuxContainerResources { cpu_shares: 16, memory_limit_in_bytes: 8 << 20, ..Default::default() }),
            resources: Some(pb::LinuxContainerResources {
                cpu_period: 100_000,
                cpu_quota: 50_000,
                cpu_shares: 512,
                memory_limit_in_bytes: 1 << 28,
                oom_score_adj: -500,
                cpuset_cpus: "0-1".into(),
                cpuset_mems: "0".into(),
                hugepage_limits: vec![pb::HugepageLimit { page_size: "2MB".into(), limit: 4 << 20 }],
                unified: [("memory.high".into(), "134217728".into())].into(),
                memory_swap_limit_in_bytes: 2 << 28,
            }),
        };
        record_resources(&mut r, &upd).unwrap();
        let v = verbose_info(&r.pods["p1"], 42, true);
        assert_eq!(v["overhead"], json!({"linux": {"cpu_shares": 16, "memory_limit_in_bytes": 8 << 20}}));
        assert_eq!(
            v["resources"],
            json!({
                "linux": {
                    "cpu_period": 100_000,
                    "cpu_quota": 50_000,
                    "cpu_shares": 512,
                    "memory_limit_in_bytes": 1 << 28,
                    "oom_score_adj": -500,
                    "cpuset_cpus": "0-1",
                    "cpuset_mems": "0",
                    "hugepage_limits": [{"page_size": "2MB", "limit": 4 << 20}],
                    "unified": {"memory.high": "134217728"},
                    "memory_swap_limit_in_bytes": 2 << 28,
                }
            })
        );
    }

    #[test]
    fn run_pod_sandbox_records_initial_overhead_and_resources() {
        let md = pb::PodSandboxMetadata { name: "p".into(), namespace: "ns".into(), uid: "u".into(), attempt: 0 };
        let linux = pb::LinuxPodSandboxConfig {
            overhead: Some(pb::LinuxContainerResources { cpu_shares: 32, memory_limit_in_bytes: 16 << 20, ..Default::default() }),
            resources: Some(pb::LinuxContainerResources {
                cpu_period: 100_000,
                cpu_quota: 25_000,
                cpuset_cpus: "0".into(),
                hugepage_limits: vec![pb::HugepageLimit { page_size: "2MB".into(), limit: 2 << 20 }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let c = pb::PodSandboxConfig { metadata: Some(md.clone()), linux: Some(linux.clone()), ..Default::default() };
        let rec = pod_rec("p1".into(), String::new(), &c, &md, &linux, &pb::NamespaceOption::default());
        assert_eq!(rec.overhead.as_ref().map(|x| (x.cpu_shares, x.memory)), Some((32, 16 << 20)));
        assert_eq!(rec.resources.as_ref().map(|x| (x.cpu_period, x.cpu_quota)), Some((100_000, 25_000)));
        let v = verbose_info(&rec, 1, true);
        assert_eq!(v["overhead"]["linux"]["cpu_shares"], 32);
        assert_eq!(v["resources"]["linux"]["cpuset_cpus"], "0");
        assert_eq!(v["resources"]["linux"]["hugepage_limits"], json!([{"page_size": "2MB", "limit": 2 << 20}]));
    }

    #[test]
    fn holder_spec_sets_host_pid_and_host_ipc_and_blocks_ipc_sysctls() {
        let cfg = pb::PodSandboxConfig::default();
        let (spec, _) = holder_spec("pod1", &cfg, false, true, true, false).unwrap();
        assert_eq!(spec.pid_mode, "host");
        assert_eq!(spec.host_opts["IpcMode"], json!("host"));

        let mut bad = pb::PodSandboxConfig {
            linux: Some(pb::LinuxPodSandboxConfig {
                sysctls: [("kernel.shmmax".into(), "65536".into())].into_iter().collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(holder_spec("pod2", &bad, false, false, true, false).is_err());
        bad.linux.as_mut().unwrap().sysctls.clear();
        let (plain, _) = holder_spec("pod3", &bad, false, false, false, false).unwrap();
        assert!(plain.pid_mode.is_empty());
        assert!(plain.host_opts.get("IpcMode").is_none());
        assert_eq!(plain.host_opts["CgroupParent"], json!(DEFAULT_CGROUP_PARENT));
    }

    #[test]
    fn holder_spec_uses_explicit_or_default_cgroup_parent_and_rejects_bad() {
        assert_eq!(effective_cgroup_parent("").unwrap(), DEFAULT_CGROUP_PARENT);
        assert_eq!(effective_cgroup_parent("/kubepods/burstable/pod1/").unwrap(), "/kubepods/burstable/pod1");
        assert_eq!(effective_cgroup_parent("../escape").unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(effective_cgroup_parent("/").unwrap_err().code(), tonic::Code::InvalidArgument);

        let custom = pb::PodSandboxConfig {
            linux: Some(pb::LinuxPodSandboxConfig {
                cgroup_parent: "/kubepods/pod-abc".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (spec, _) = holder_spec("pod-cg", &custom, false, false, false, false).unwrap();
        assert_eq!(spec.host_opts["CgroupParent"], json!("/kubepods/pod-abc"));

        let invalid_cg = pb::PodSandboxConfig {
            linux: Some(pb::LinuxPodSandboxConfig {
                cgroup_parent: "/kubepods/../escape".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(holder_spec("pod-bad", &invalid_cg, false, false, false, false).unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn holder_spec_cni_mode_disables_kiri_bridge_and_dnat_ports() {
        let cfg = pb::PodSandboxConfig {
            port_mappings: vec![
                pb::PortMapping { protocol: pb::Protocol::Tcp as i32, container_port: 80, host_port: 8080, host_ip: "127.0.0.1".into() },
                pb::PortMapping { protocol: pb::Protocol::Tcp as i32, container_port: 443, host_port: 0, host_ip: String::new() },
            ],
            ..Default::default()
        };
        let (cni_spec, cni_ports) = holder_spec("pod-cni", &cfg, false, false, false, true).unwrap();
        assert_eq!(cni_spec.network_mode, "none");
        assert!(cni_spec.ports.is_empty(), "CNI pods must never use Kiri bridge DNAT");
        assert_eq!(cni_ports.len(), 1);
        assert_eq!(cni_ports[0].host_port, 8080);
        assert_eq!(cni_ports[0].container_port, 80);
        assert_eq!(cni_ports[0].protocol, "tcp");
        assert_eq!(cni_ports[0].host_ip, "127.0.0.1");

        // Desktop/VM mode keeps Kiri bridge and DNAT bindings.
        let (desk_spec, _) = holder_spec("pod-desk", &cfg, false, false, false, false).unwrap();
        assert_eq!(desk_spec.network_mode, "bridge");
        assert_eq!(desk_spec.ports.len(), 1);
    }

    #[test]
    fn cni_runtime_config_bandwidth_and_args_validation() {
        use crate::daemon::cni::{CniPortMapping, build_runtime_config, parse_bandwidth_bps};

        assert_eq!(parse_bandwidth_bps("10M").unwrap(), 10_000_000);
        assert_eq!(parse_bandwidth_bps("1Mi").unwrap(), 1_048_576);
        assert_eq!(parse_bandwidth_bps("500k").unwrap(), 500_000);
        assert_eq!(parse_bandwidth_bps("1.5G").unwrap(), 1_500_000_000);
        assert!(parse_bandwidth_bps("-1M").is_err());
        assert!(parse_bandwidth_bps("0").is_err());
        assert!(parse_bandwidth_bps("bogus").is_err());

        let anns: std::collections::HashMap<String, String> = [
            ("kubernetes.io/ingress-bandwidth".into(), "10M".into()),
            ("kubernetes.io/egress-bandwidth".into(), "5M".into()),
            ("custom/key".into(), "val".into()),
        ]
        .into_iter()
        .collect();
        let rc = build_runtime_config(
            &[CniPortMapping { host_port: 8080, container_port: 80, protocol: "tcp", host_ip: "0.0.0.0".into() }],
            &anns,
            &["10.96.0.10".into()],
            &["default.svc.cluster.local".into()],
            &["ndots:5".into()],
            "/kubepods/burstable/pod1",
        )
        .unwrap();
        assert_eq!(rc["portMappings"][0]["hostPort"], 8080);
        assert_eq!(rc["bandwidth"]["ingressRate"], 10_000_000u64);
        assert_eq!(rc["bandwidth"]["ingressBurst"], u32::MAX);
        assert_eq!(rc["bandwidth"]["egressRate"], 5_000_000u64);
        assert_eq!(rc["bandwidth"]["egressBurst"], u32::MAX);
        assert_eq!(rc["dns"]["servers"][0], "10.96.0.10");
        assert_eq!(rc["cgroupPath"], "/kubepods/burstable/pod1");
        assert_eq!(rc["io.kubernetes.cri.pod-annotations"]["custom/key"], "val");

        #[cfg(any(target_os = "linux", all(unix, test)))]
        {
            let bad = crate::daemon::cni::exec::PodArgs {
                namespace: "default;evil=1".into(),
                name: "pod".into(),
                container_id: "a".repeat(64),
                uid: "u1".into(),
            };
            assert!(bad.to_cni_args_checked().is_err());
            let good = crate::daemon::cni::exec::PodArgs {
                namespace: "default".into(),
                name: "pod".into(),
                container_id: "a".repeat(64),
                uid: "u1".into(),
            };
            let s = good.to_cni_args_checked().unwrap();
            assert!(s.contains("IgnoreUnknown=1"));
            assert!(s.contains("K8S_POD_NAMESPACE=default"));
            assert!(s.contains("K8S_POD_NAME=pod"));
            assert!(s.contains(&format!("K8S_POD_INFRA_CONTAINER_ID={}", "a".repeat(64))));
            assert!(s.contains("K8S_POD_UID=u1"));
        }
    }

    #[test]
    fn userns_validation_and_holder_spec() {
        let pod_ns = pb::UserNamespace {
            mode: pb::NamespaceMode::Pod as i32,
            uids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            gids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
        };
        let (is_pod, uids, gids) = validate_userns_options(&pod_ns, false, false).unwrap();
        assert!(is_pod);
        assert_eq!(uids, [store::IdMapping { container_id: 0, host_id: 65536, length: 65536 }]);
        assert_eq!(gids, [store::IdMapping { container_id: 0, host_id: 65536, length: 65536 }]);

        // hostPID or hostIPC cannot be combined with POD userns.
        assert!(validate_userns_options(&pod_ns, true, false).is_err());
        assert!(validate_userns_options(&pod_ns, false, true).is_err());

        // NODE mode with empty mappings is normal host-user pod.
        let node_ns = pb::UserNamespace { mode: pb::NamespaceMode::Node as i32, ..Default::default() };
        let (is_pod, uids, gids) = validate_userns_options(&node_ns, false, false).unwrap();
        assert!(!is_pod && uids.is_empty() && gids.is_empty());

        // NODE mode with non-empty mappings is rejected.
        let bad_node = pb::UserNamespace {
            mode: pb::NamespaceMode::Node as i32,
            uids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            gids: Vec::new(),
        };
        assert!(validate_userns_options(&bad_node, false, false).is_err());

        // POD mode missing uid 0, zero length, or overlapping ranges is rejected.
        let no_root = pb::UserNamespace {
            mode: pb::NamespaceMode::Pod as i32,
            uids: vec![pb::IdMapping { container_id: 1000, host_id: 65536, length: 1000 }],
            gids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
        };
        assert!(validate_userns_options(&no_root, false, false).is_err());
        let zero_len = pb::UserNamespace {
            mode: pb::NamespaceMode::Pod as i32,
            uids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 0 }],
            gids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
        };
        assert!(validate_userns_options(&zero_len, false, false).is_err());
        let overlap = pb::UserNamespace {
            mode: pb::NamespaceMode::Pod as i32,
            uids: vec![
                pb::IdMapping { container_id: 0, host_id: 65536, length: 1000 },
                pb::IdMapping { container_id: 500, host_id: 70000, length: 1000 },
            ],
            gids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
        };
        assert!(validate_userns_options(&overlap, false, false).is_err());

        // CONTAINER and TARGET modes are refused for user namespaces.
        let bad_mode = pb::UserNamespace { mode: pb::NamespaceMode::Container as i32, ..Default::default() };
        assert!(validate_userns_options(&bad_mode, false, false).is_err());

        // holder_spec emits UsernsMap when POD userns is set.
        let cfg = pb::PodSandboxConfig {
            linux: Some(pb::LinuxPodSandboxConfig {
                security_context: Some(pb::LinuxSandboxSecurityContext {
                    namespace_options: Some(pb::NamespaceOption {
                        userns_options: Some(pod_ns),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (spec, _) = holder_spec("pod-userns", &cfg, false, false, false, false).unwrap();
        assert_eq!(
            spec.host_opts["UsernsMap"],
            serde_json::json!({
                "uids": [[0, 65536, 65536]],
                "gids": [[0, 65536, 65536]],
            })
        );
    }
}

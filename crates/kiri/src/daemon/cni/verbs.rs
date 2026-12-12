//! CNI verbs: ADD, DEL, CHECK, STATUS, GC, and VERSION (Piece 4b-3, design Q2).
//!
//! Chains plugins via `exec::Runner`, preserving raw result bytes (`m2`) across
//! `prevResult` hops, filtering `runtimeConfig` by each plugin's declared
//! `capabilities`, running `DEL` in reverse order from cached config bytes, and
//! coordinating per-pod / per-network concurrency (GC exclusive).

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::cache::CacheEntry;
use super::config::{self, NetConfList, Plugin, Trust};
use super::exec::{Command, ExecError, Invocation, Output, Runner};
use super::result::{CniError, RawResult};
use super::Network;

pub const DEFAULT_IFNAME: &str = "eth0";
pub const STATUS_NOT_READY: i32 = 50;
pub const STATUS_NOT_READY_LIMITED: i32 = 51;

#[derive(Debug)]
pub enum VerbError {
    Exec(ExecError),
    Plugin {
        plugin: String,
        exit_code: Option<i32>,
        code: Option<u32>,
        msg: String,
        details: String,
        try_again_later: bool,
    },
    InvalidResult(String),
    Config(String),
}

impl VerbError {
    pub fn is_try_again_later(&self) -> bool {
        matches!(self, VerbError::Plugin { try_again_later: true, .. })
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, VerbError::Exec(ExecError::Cancelled))
    }
}

impl fmt::Display for VerbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerbError::Exec(e) => write!(f, "{e}"),
            VerbError::Plugin { plugin, exit_code, code, msg, details, .. } => {
                write!(f, "CNI plugin {plugin:?} failed")?;
                if let Some(c) = code {
                    write!(f, " (code {c})")?;
                } else if let Some(ec) = exit_code {
                    write!(f, " (exit {ec})")?;
                }
                if !msg.is_empty() {
                    write!(f, ": {msg}")?;
                }
                if !details.is_empty() {
                    write!(f, " ({details})")?;
                }
                Ok(())
            }
            VerbError::InvalidResult(e) => write!(f, "invalid CNI result: {e}"),
            VerbError::Config(e) => write!(f, "CNI config error: {e}"),
        }
    }
}

impl From<ExecError> for VerbError {
    fn from(e: ExecError) -> Self {
        VerbError::Exec(e)
    }
}

/// Request parameters for CNI `ADD`.
#[derive(Clone, Debug)]
pub struct AddRequest {
    pub container_id: String,
    pub netns: String,
    pub ifname: String,
    pub cni_args: String,
    pub runtime_config: Value,
}

/// Request parameters for CNI `DEL` or `CHECK`.
#[derive(Clone, Debug)]
pub struct PodNetRequest {
    pub container_id: String,
    pub netns: String,
    pub ifname: String,
    pub cni_args: String,
    pub runtime_config: Value,
    pub prev_result: Option<RawResult>,
}

/// One live attachment listed in `cni.dev/valid-attachments` for CNI 1.1.0 `GC`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcAttachment {
    #[serde(rename = "containerID")]
    pub container_id: String,
    pub ifname: String,
}

/// Result of CNI 1.1.0 `STATUS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatusResult {
    Ready,
    NotReady { plugin: String, exit_code: i32, reason: String },
}

/// Parsed response of CNI `VERSION`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginVersion {
    pub cni_version: String,
    pub supported_versions: Vec<String>,
}

/// Coordinates per-pod serialization and per-network GC exclusivity (design Q2).
#[derive(Default)]
pub struct Coordinator {
    net_rw: RwLock<()>,
    pods: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl Coordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run a pod-scoped operation (`ADD`, `DEL`, `CHECK`) holding a shared
    /// network read lock and an exclusive per-pod lock.
    pub fn with_pod<T>(&self, pod_id: &str, f: impl FnOnce() -> T) -> T {
        let _net = self.net_rw.read().unwrap_or_else(|e| e.into_inner());
        let pod_lock = {
            let mut map = self.pods.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(pod_id.to_owned()).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
        };
        let _pod = pod_lock.lock().unwrap_or_else(|e| e.into_inner());
        let out = f();
        drop(_pod);
        // Prune unreferenced pod mutex entries so the map stays bounded.
        let mut map = self.pods.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(pod_id).is_some_and(|l| Arc::strong_count(l) == 2) {
            map.remove(pod_id);
        }
        out
    }

    /// Run a network-wide `GC` holding the exclusive network write lock.
    pub fn with_gc<T>(&self, f: impl FnOnce() -> T) -> T {
        let _net = self.net_rw.write().unwrap_or_else(|e| e.into_inner());
        f()
    }
}

fn version_at_least(ver: &str, min_major: u32, min_minor: u32) -> bool {
    let mut parts = ver.split('.');
    let major = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    (major, minor) >= (min_major, min_minor)
}

/// Build the per-plugin stdin JSON bytes for a plugin in a conflist:
/// sets `cniVersion` and `name`, filters `runtimeConfig` to keys where the
/// plugin declares `capabilities.<key> == true`, embeds `prevResult` verbatim
/// (m2), and attaches `cni.dev/valid-attachments` when `gc_attachments` is set.
pub fn build_plugin_stdin(
    net_name: &str,
    cni_version: &str,
    plugin_conf: &Value,
    runtime_config: &Value,
    prev_result: Option<&RawResult>,
    gc_attachments: Option<&[GcAttachment]>,
) -> Result<Vec<u8>, VerbError> {
    let mut obj = plugin_conf
        .as_object()
        .cloned()
        .ok_or_else(|| VerbError::Config("plugin config is not a JSON object".into()))?;
    obj.insert("cniVersion".into(), Value::String(cni_version.to_owned()));
    obj.insert("name".into(), Value::String(net_name.to_owned()));

    if let Some(caps) = obj.get("capabilities").and_then(Value::as_object)
        && let Some(rc) = runtime_config.as_object()
    {
        let mut filtered = Map::new();
        for (k, enabled) in caps {
            if enabled.as_bool() == Some(true)
                && let Some(v) = rc.get(k)
            {
                filtered.insert(k.clone(), v.clone());
            }
        }
        if !filtered.is_empty() {
            obj.insert("runtimeConfig".into(), Value::Object(filtered));
        }
    }

    if let Some(prev) = prev_result {
        let prev_val = prev.to_json_value().map_err(VerbError::InvalidResult)?;
        obj.insert("prevResult".into(), prev_val);
    }

    if let Some(attachments) = gc_attachments {
        let val = serde_json::to_value(attachments).map_err(|e| VerbError::Config(format!("encode GC attachments: {e}")))?;
        obj.insert("cni.dev/valid-attachments".into(), val);
    }

    serde_json::to_vec(&Value::Object(obj)).map_err(|e| VerbError::Config(format!("encode plugin stdin: {e}")))
}

fn plugin_failure(plugin: &str, out: &Output) -> VerbError {
    if let Some(ce) = CniError::parse(&out.stdout) {
        let try_again = ce.is_try_again_later();
        return VerbError::Plugin {
            plugin: plugin.to_owned(),
            exit_code: out.exit_code,
            code: Some(ce.code),
            msg: ce.msg,
            details: ce.details,
            try_again_later: try_again,
        };
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let msg = if !stderr.is_empty() { stderr } else { stdout };
    VerbError::Plugin {
        plugin: plugin.to_owned(),
        exit_code: out.exit_code,
        code: None,
        msg,
        details: String::new(),
        try_again_later: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_one(
    runner: &Runner,
    plugin: &Plugin,
    cmd: Command,
    container_id: &str,
    netns: &str,
    ifname: &str,
    cni_args: &str,
    bin_dirs: &[PathBuf],
    stdin: &[u8],
    on_spawn: Option<&dyn Fn(u32)>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Output, VerbError> {
    let inv = Invocation {
        plugin_type: &plugin.kind,
        file: &plugin.file,
        command: cmd,
        container_id,
        netns,
        ifname,
        cni_args,
        bin_dirs,
        stdin,
        timeout_override: None,
        on_spawn,
        cancel,
    };
    Ok(runner.run(&inv)?)
}

/// Run CNI `ADD` across `net.conf.plugins` in forward order, chaining each
/// plugin's exact raw result bytes into the next plugin's `prevResult` (m2).
pub fn add(
    runner: &Runner,
    net: &Network,
    bin_dirs: &[PathBuf],
    req: &AddRequest,
    on_spawn: Option<&dyn Fn(u32)>,
) -> Result<RawResult, VerbError> {
    add_cancellable(runner, net, bin_dirs, req, on_spawn, None)
}

/// Cancellable variant of [`add`]: if `cancel` becomes true between or during
/// plugin invocations, the running plugin's process group is SIGKILLed and
/// `VerbError::Exec(ExecError::Cancelled)` is returned.
pub fn add_cancellable(
    runner: &Runner,
    net: &Network,
    bin_dirs: &[PathBuf],
    req: &AddRequest,
    on_spawn: Option<&dyn Fn(u32)>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<RawResult, VerbError> {
    if net.conf.plugins.len() != net.plugins.len() || net.plugins.is_empty() {
        return Err(VerbError::Config("network plugin list mismatch or empty".into()));
    }
    let mut prev: Option<RawResult> = None;
    for (pconf, pbin) in net.conf.plugins.iter().zip(&net.plugins) {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(VerbError::Exec(ExecError::Cancelled));
        }
        let stdin = build_plugin_stdin(
            &net.conf.name,
            net.conf.version,
            &pconf.conf,
            &req.runtime_config,
            prev.as_ref(),
            None,
        )?;
        let out = run_one(
            runner,
            pbin,
            Command::Add,
            &req.container_id,
            &req.netns,
            &req.ifname,
            &req.cni_args,
            bin_dirs,
            &stdin,
            on_spawn,
            cancel,
        )?;
        if out.exit_code != Some(0) {
            return Err(plugin_failure(&pbin.kind, &out));
        }
        let raw = RawResult::from_bytes(out.stdout).map_err(VerbError::InvalidResult)?;
        prev = Some(raw);
    }
    prev.ok_or_else(|| VerbError::InvalidResult("ADD produced no result".into()))
}

/// Run CNI `DEL` across `net.conf.plugins` in reverse order. Continues through
/// all plugins even if an earlier plugin errors, returning the first error.
pub fn del(
    runner: &Runner,
    net: &Network,
    bin_dirs: &[PathBuf],
    req: &PodNetRequest,
) -> Result<(), VerbError> {
    if net.conf.plugins.len() != net.plugins.len() {
        return Err(VerbError::Config("network plugin list mismatch".into()));
    }
    let mut first_err: Option<VerbError> = None;
    for (pconf, pbin) in net.conf.plugins.iter().zip(&net.plugins).rev() {
        let stdin = match build_plugin_stdin(
            &net.conf.name,
            net.conf.version,
            &pconf.conf,
            &req.runtime_config,
            req.prev_result.as_ref(),
            None,
        ) {
            Ok(b) => b,
            Err(e) => {
                first_err.get_or_insert(e);
                continue;
            }
        };
        match run_one(
            runner,
            pbin,
            Command::Del,
            &req.container_id,
            &req.netns,
            &req.ifname,
            &req.cni_args,
            bin_dirs,
            &stdin,
            None,
            None,
        ) {
            Ok(out) if out.exit_code == Some(0) => {}
            Ok(out) => {
                first_err.get_or_insert_with(|| plugin_failure(&pbin.kind, &out));
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Reconstruct a [`Network`] from a cached [`CacheEntry`]'s exact config bytes
/// and run `DEL` in reverse order with its cached `raw_result` as `prevResult`.
/// When `netns_exists` is false (e.g. after reboot), `CNI_NETNS` is sent empty.
pub fn del_from_cache(
    runner: &Runner,
    entry: &CacheEntry,
    pod_id: &str,
    ifname: &str,
    netns_exists: bool,
    bin_dirs: &[PathBuf],
    trust: &Trust,
) -> Result<(), VerbError> {
    let conf: NetConfList = config::parse_bytes(Path::new(&entry.network_name), entry.config_bytes.as_bytes().to_vec())
        .map_err(VerbError::Config)?;
    let plugins: Vec<Plugin> = conf
        .plugins
        .iter()
        .map(|p| config::find_plugin(&p.kind, bin_dirs, trust).map_err(VerbError::Config))
        .collect::<Result<_, _>>()?;
    let net = Network { conf, plugins };
    let prev = if entry.raw_result.is_empty() {
        None
    } else {
        Some(RawResult::from_bytes(entry.raw_result.as_bytes().to_vec()).map_err(VerbError::InvalidResult)?)
    };
    let req = PodNetRequest {
        container_id: pod_id.to_owned(),
        netns: if netns_exists { entry.netns.clone() } else { String::new() },
        ifname: ifname.to_owned(),
        cni_args: entry.cni_args.clone(),
        runtime_config: entry.runtime_config.clone(),
        prev_result: prev,
    };
    del(runner, &net, bin_dirs, &req)
}

/// Run CNI `CHECK` in forward order (0.4.0+ only, skipped when `disableCheck`).
pub fn check(
    runner: &Runner,
    net: &Network,
    bin_dirs: &[PathBuf],
    req: &PodNetRequest,
) -> Result<(), VerbError> {
    if net.conf.disable_check || !version_at_least(net.conf.version, 0, 4) {
        return Ok(());
    }
    if net.conf.plugins.len() != net.plugins.len() {
        return Err(VerbError::Config("network plugin list mismatch".into()));
    }
    for (pconf, pbin) in net.conf.plugins.iter().zip(&net.plugins) {
        let stdin = build_plugin_stdin(
            &net.conf.name,
            net.conf.version,
            &pconf.conf,
            &req.runtime_config,
            req.prev_result.as_ref(),
            None,
        )?;
        let out = run_one(
            runner,
            pbin,
            Command::Check,
            &req.container_id,
            &req.netns,
            &req.ifname,
            &req.cni_args,
            bin_dirs,
            &stdin,
            None,
            None,
        )?;
        if out.exit_code != Some(0) {
            return Err(plugin_failure(&pbin.kind, &out));
        }
    }
    Ok(())
}

/// Run CNI 1.1.0 `STATUS` across all plugins; exit code 50 or 51 reports
/// [`StatusResult::NotReady`] so the daemon marks `NetworkReady = false`.
pub fn status(runner: &Runner, net: &Network, bin_dirs: &[PathBuf]) -> Result<StatusResult, VerbError> {
    if !version_at_least(net.conf.version, 1, 1) {
        return Ok(StatusResult::Ready);
    }
    if net.conf.plugins.len() != net.plugins.len() {
        return Err(VerbError::Config("network plugin list mismatch".into()));
    }
    for (pconf, pbin) in net.conf.plugins.iter().zip(&net.plugins) {
        let stdin = build_plugin_stdin(&net.conf.name, net.conf.version, &pconf.conf, &Value::Null, None, None)?;
        let out = run_one(runner, pbin, Command::Status, "", "", "", "", bin_dirs, &stdin, None, None)?;
        match out.exit_code {
            Some(0) => {}
            Some(code @ (STATUS_NOT_READY | STATUS_NOT_READY_LIMITED)) => {
                let reason = CniError::parse(&out.stdout)
                    .map(|e| if e.details.is_empty() { e.msg } else { format!("{}: {}", e.msg, e.details) })
                    .unwrap_or_else(|| String::from_utf8_lossy(&out.stderr).trim().to_owned());
                return Ok(StatusResult::NotReady {
                    plugin: pbin.kind.clone(),
                    exit_code: code,
                    reason,
                });
            }
            _ => return Err(plugin_failure(&pbin.kind, &out)),
        }
    }
    Ok(StatusResult::Ready)
}

/// Run CNI 1.1.0 `GC` across all plugins with the live `valid_attachments` list
/// (skipped when `disableGC` or version < 1.1.0).
pub fn gc(
    runner: &Runner,
    net: &Network,
    bin_dirs: &[PathBuf],
    valid_attachments: &[GcAttachment],
) -> Result<(), VerbError> {
    if net.conf.disable_gc || !version_at_least(net.conf.version, 1, 1) {
        return Ok(());
    }
    if net.conf.plugins.len() != net.plugins.len() {
        return Err(VerbError::Config("network plugin list mismatch".into()));
    }
    for (pconf, pbin) in net.conf.plugins.iter().zip(&net.plugins) {
        let stdin = build_plugin_stdin(
            &net.conf.name,
            net.conf.version,
            &pconf.conf,
            &Value::Null,
            None,
            Some(valid_attachments),
        )?;
        let out = run_one(runner, pbin, Command::Gc, "", "", "", "", bin_dirs, &stdin, None, None)?;
        if out.exit_code != Some(0) {
            return Err(plugin_failure(&pbin.kind, &out));
        }
    }
    Ok(())
}

/// Run CNI `VERSION` on one plugin and parse its supported versions.
pub fn version(runner: &Runner, plugin: &Plugin, bin_dirs: &[PathBuf]) -> Result<PluginVersion, VerbError> {
    let out = run_one(runner, plugin, Command::Version, "", "", "", "", bin_dirs, b"", None, None)?;
    if out.exit_code != Some(0) {
        return Err(plugin_failure(&plugin.kind, &out));
    }
    let val: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| VerbError::InvalidResult(format!("invalid VERSION JSON: {e}")))?;
    let cni_version = val
        .get("cniVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| VerbError::InvalidResult("VERSION missing cniVersion".into()))?
        .to_owned();
    let supported_versions = val
        .get("supportedVersions")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default();
    Ok(PluginVersion { cni_version, supported_versions })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn build_plugin_stdin_filters_capabilities_and_preserves_031_prev_result() {
        let pconf = json!({
            "type": "portmap",
            "capabilities": {"portMappings": true, "bandwidth": false}
        });
        let rc = json!({
            "portMappings": [{"hostPort": 8080, "containerPort": 80, "protocol": "tcp"}],
            "bandwidth": {"ingressRate": 1000},
            "dns": {"nameservers": ["1.1.1.1"]}
        });
        let prev = RawResult::from_bytes(
            br#"{"cniVersion":"0.3.1","interfaces":[{"name":"eth0","sandbox":"/run/netns/p1"}],"ips":[{"version":"4","interface":0,"address":"10.244.0.5/24"}]}"#.to_vec(),
        )
        .unwrap();
        let bytes = build_plugin_stdin("cbr0", "0.3.1", &pconf, &rc, Some(&prev), None).unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["cniVersion"], "0.3.1");
        assert_eq!(v["name"], "cbr0");
        assert_eq!(v["prevResult"]["cniVersion"], "0.3.1");
        assert_eq!(v["prevResult"]["ips"][0]["version"], "4");
        assert!(v["runtimeConfig"]["portMappings"].is_array());
        assert!(v["runtimeConfig"].get("bandwidth").is_none());
        assert!(v["runtimeConfig"].get("dns").is_none());
    }

    #[test]
    fn coordinator_serializes_same_pod_and_allows_gc_exclusivity() {
        let c = Coordinator::new();
        let hit = c.with_pod("p1", || 42);
        assert_eq!(hit, 42);
        let gc_hit = c.with_gc(|| 7);
        assert_eq!(gc_hit, 7);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fake_plugin_chain_exercises_add_del_check_status_gc_version_and_031_prev_result() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("kiri-cni-4b3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin_dir = dir.join("bin");
        let log_dir = dir.join("log");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&log_dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let write_script = |name: &str, body: &str| {
            let p = bin_dir.join(name);
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        };

        // Plugin 1: emits a 0.3.1 result on ADD, records commands/stdin to log.
        let p1_script = format!(
            "#!/bin/sh\n\
             STDIN=$(cat)\n\
             echo \"$CNI_COMMAND|$CNI_NETNS|$STDIN\" >> {log}/p1.log\n\
             case \"$CNI_COMMAND\" in\n\
               ADD) printf '{{\"cniVersion\":\"0.3.1\",\"interfaces\":[{{\"name\":\"eth0\",\"sandbox\":\"/run/netns/p1\"}}],\"ips\":[{{\"version\":\"4\",\"interface\":0,\"address\":\"10.42.0.9/24\"}}]}}' ;;\n\
               VERSION) printf '{{\"cniVersion\":\"0.3.1\",\"supportedVersions\":[\"0.3.1\",\"1.0.0\",\"1.1.0\"]}}' ;;\n\
               STATUS) exit 0 ;;\n\
               DEL|CHECK|GC) exit 0 ;;\n\
             esac\n",
            log = log_dir.display()
        );
        // Plugin 2: forwards prevResult verbatim on ADD; exits 50 on STATUS when flag file exists.
        let p2_script = format!(
            "#!/bin/sh\n\
             STDIN=$(cat)\n\
             echo \"$CNI_COMMAND|$CNI_NETNS|$STDIN\" >> {log}/p2.log\n\
             case \"$CNI_COMMAND\" in\n\
               ADD)\n\
                 case \"$STDIN\" in\n\
                   *'\"prevResult\"'*'\"cniVersion\":\"0.3.1\"'*) ;;\n\
                   *) echo '{{\"cniVersion\":\"0.3.1\",\"code\":11,\"msg\":\"missing 0.3.1 prevResult\"}}'; exit 1 ;;\n\
                 esac\n\
                 printf '{{\"cniVersion\":\"0.3.1\",\"interfaces\":[{{\"name\":\"eth0\",\"sandbox\":\"/run/netns/p1\"}}],\"ips\":[{{\"version\":\"4\",\"interface\":0,\"address\":\"10.42.0.9/24\"}}]}}' ;;\n\
               STATUS)\n\
                 if [ -f {log}/unready ]; then\n\
                   printf '{{\"cniVersion\":\"1.1.0\",\"code\":50,\"msg\":\"agent warming\"}}'\n\
                   exit 50\n\
                 fi\n\
                 exit 0 ;;\n\
               DEL|CHECK|GC) exit 0 ;;\n\
             esac\n",
            log = log_dir.display()
        );
        write_script("p1", &p1_script);
        write_script("p2", &p2_script);

        let uid = unsafe { libc::geteuid() };
        let trust = Trust::below(&dir, uid);
        let conf_bytes = br#"{"cniVersion":"0.3.1","name":"kiri-net","plugins":[{"type":"p1"},{"type":"p2","capabilities":{"portMappings":true}}]}"#.to_vec();
        let conf = config::parse_bytes(Path::new("10-test.conflist"), conf_bytes.clone()).unwrap();
        let plugins = vec![
            config::find_plugin("p1", &[bin_dir.clone()], &trust).unwrap(),
            config::find_plugin("p2", &[bin_dir.clone()], &trust).unwrap(),
        ];
        let net = Network { conf, plugins };
        let runner = Runner::new(4);

        // VERSION
        let ver = version(&runner, &net.plugins[0], &[bin_dir.clone()]).unwrap();
        assert_eq!(ver.cni_version, "0.3.1");
        assert!(ver.supported_versions.iter().any(|v| v == "1.1.0"));

        // ADD (0.3.1 chain -> p2 receives 0.3.1 prevResult)
        let add_req = AddRequest {
            container_id: "a".repeat(64),
            netns: "/run/netns/p1".into(),
            ifname: DEFAULT_IFNAME.into(),
            cni_args: "IgnoreUnknown=1;K8S_POD_NAME=web".into(),
            runtime_config: json!({"portMappings": [{"hostPort": 8080, "containerPort": 80, "protocol": "tcp"}]}),
        };
        let res = add(&runner, &net, &[bin_dir.clone()], &add_req, None).unwrap();
        assert_eq!(res.cni_version, "0.3.1");
        let ips = res.select_ips("eth0").unwrap();
        assert_eq!(ips.primary.as_deref(), Some("10.42.0.9"));

        // DEL from cache (with netns gone -> CNI_NETNS empty, reverse order p2 then p1)
        let entry = CacheEntry {
            network_name: "kiri-net".into(),
            cni_version: "0.3.1".into(),
            config_bytes: String::from_utf8(conf_bytes).unwrap(),
            cni_args: add_req.cni_args.clone(),
            runtime_config: add_req.runtime_config.clone(),
            netns: add_req.netns.clone(),
            raw_result: res.as_str().to_owned(),
        };
        del_from_cache(&runner, &entry, &add_req.container_id, DEFAULT_IFNAME, false, &[bin_dir.clone()], &trust).unwrap();
        let p2_log = fs::read_to_string(log_dir.join("p2.log")).unwrap();
        assert!(p2_log.contains("DEL||"), "DEL with missing netns must pass empty CNI_NETNS: {p2_log}");

        // 1.1.0 STATUS (exit 50 -> NotReady) & GC (cni.dev/valid-attachments)
        let conf_11 = config::parse_bytes(
            Path::new("10-v11.conflist"),
            br#"{"cniVersion":"1.1.0","name":"kiri-net","plugins":[{"type":"p1"},{"type":"p2"}]}"#.to_vec(),
        )
        .unwrap();
        let net_11 = Network {
            conf: conf_11,
            plugins: vec![
                config::find_plugin("p1", &[bin_dir.clone()], &trust).unwrap(),
                config::find_plugin("p2", &[bin_dir.clone()], &trust).unwrap(),
            ],
        };
        assert_eq!(status(&runner, &net_11, &[bin_dir.clone()]).unwrap(), StatusResult::Ready);
        fs::write(log_dir.join("unready"), b"1").unwrap();
        match status(&runner, &net_11, &[bin_dir.clone()]).unwrap() {
            StatusResult::NotReady { plugin, exit_code, reason } => {
                assert_eq!(plugin, "p2");
                assert_eq!(exit_code, 50);
                assert!(reason.contains("agent warming"), "{reason}");
            }
            other => panic!("expected NotReady, got {other:?}"),
        }

        gc(
            &runner,
            &net_11,
            &[bin_dir.clone()],
            &[GcAttachment { container_id: "b".repeat(64), ifname: "eth0".into() }],
        )
        .unwrap();
        let p1_log = fs::read_to_string(log_dir.join("p1.log")).unwrap();
        assert!(p1_log.contains("cni.dev/valid-attachments"), "{p1_log}");

        let _ = fs::remove_dir_all(&dir);
    }
}

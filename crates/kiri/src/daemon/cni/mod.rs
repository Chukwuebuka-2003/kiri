//! CNI, on a Kubernetes node only (design D, Q2). The desktop and VM CRI
//! path keeps Kiri's bridge and never gets here.
//!
//! [`Cni::network`] is the node's network: the conf dir's winning conflist
//! (config.rs) and each of its plugin binaries, checked and open. It is
//! checked again on every call: the conf dir is listed and each file's
//! (inode, mtime, size) compared, so a rewrite in place is seen too. A
//! network that is not ready is loaded afresh each time, so binaries that
//! a CNI is still copying are picked up as they land. On Linux an inotify
//! watch on the conf dir reloads it as soon as a file changes.

#[cfg(any(target_os = "linux", all(unix, test)))]
#[allow(dead_code)]
pub mod cache;
pub mod config;
#[cfg(any(target_os = "linux", all(unix, test)))]
#[allow(dead_code)]
pub mod exec;
#[cfg(target_os = "linux")]
pub mod gc;
#[cfg(any(target_os = "linux", all(unix, test)))]
#[allow(dead_code)]
pub mod result;
#[cfg(any(target_os = "linux", all(unix, test)))]
#[allow(dead_code)]
pub mod verbs;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use config::{Entry, NetConfList, Plugin, Trust, Walk};

/// Where the node's networks and plugins are.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub conf_dir: PathBuf,
    pub bin_dirs: Vec<PathBuf>,
}

impl Settings {
    /// `KIRI_CNI_CONF_DIR` and `KIRI_CNI_BIN_DIRS` (colon-separated), then
    /// `cri.toml`'s values, then `/etc/cni/net.d` and `/opt/cni/bin`.
    #[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))]
    pub fn new(env: impl Fn(&str) -> Option<String>, toml_conf: Option<&str>, toml_bins: Option<&str>) -> Settings {
        let set = |v: Option<String>| v.filter(|v| !v.is_empty());
        let conf = set(env("KIRI_CNI_CONF_DIR")).or(toml_conf.map(str::to_owned)).unwrap_or_else(|| "/etc/cni/net.d".into());
        let bins = set(env("KIRI_CNI_BIN_DIRS")).or(toml_bins.map(str::to_owned)).unwrap_or_else(|| "/opt/cni/bin".into());
        Settings { conf_dir: conf.into(), bin_dirs: bins.split(':').filter(|d| !d.is_empty()).map(PathBuf::from).collect() }
    }
}

/// The node's CNI settings, or `None` off a node: the one place this
/// module asks about node mode. `cri.toml` may set `cni_conf_dir` and
/// `cni_bin_dirs`.
pub fn node_settings() -> Option<Settings> {
    #[cfg(target_os = "linux")]
    if crate::node::node_mode() {
        let toml = crate::node::cri_toml().ok()?;
        return Some(Settings::new(|k| std::env::var(k).ok(), toml.string("cni_conf_dir"), toml.string("cni_bin_dirs")));
    }
    None
}

/// A network Kiri may run: its conflist and each plugin's checked binary,
/// in the list's order.
#[derive(Debug)]
pub struct Network {
    pub conf: NetConfList,
    pub plugins: Vec<Plugin>,
}

/// The node's CNI.
pub struct Cni {
    pub settings: Settings,
    trust: Trust,
    /// The entries last loaded, and what they gave.
    last: Mutex<Option<(Vec<Entry>, Result<Arc<Network>, String>)>>,
    /// Latest `STATUS` poll error (CNI 1.1.0 exit 50/51 or failure); `Some` makes
    /// `NetworkReady` false even when the conflist and binaries are valid.
    status_err: Mutex<Option<String>>,
    #[cfg(any(target_os = "linux", all(unix, test)))]
    cache_dir: PathBuf,
    #[cfg(any(target_os = "linux", all(unix, test)))]
    pub runner: exec::Runner,
    #[cfg(any(target_os = "linux", all(unix, test)))]
    pub coord: verbs::Coordinator,
}

impl std::fmt::Debug for Cni {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cni").field("settings", &self.settings).finish_non_exhaustive()
    }
}

impl Cni {
    pub fn new(settings: Settings, trust: Trust) -> Cni {
        Cni {
            settings,
            trust,
            last: Mutex::new(None),
            status_err: Mutex::new(None),
            #[cfg(any(target_os = "linux", all(unix, test)))]
            cache_dir: PathBuf::from(cache::DEFAULT_CACHE_DIR),
            #[cfg(any(target_os = "linux", all(unix, test)))]
            runner: exec::Runner::default(),
            #[cfg(any(target_os = "linux", all(unix, test)))]
            coord: verbs::Coordinator::new(),
        }
    }

    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn with_cache_dir(mut self, cache_dir: PathBuf) -> Cni {
        self.cache_dir = cache_dir;
        self
    }

    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    /// Current CNI 1.1.0 `STATUS` error, if the background poller reported not ready.
    pub fn status_error(&self) -> Option<String> {
        self.status_err.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Updates the background `STATUS` poll error (Piece 4e-2).
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn set_status_error(&self, err: Option<String>) {
        *self.status_err.lock().unwrap_or_else(|e| e.into_inner()) = err;
    }

    /// The network to run, or why there is none: what `NetworkReady` says.
    pub fn network(&self) -> Result<Arc<Network>, String> {
        let dir = &self.settings.conf_dir;
        let real = match config::resolve(dir, &self.trust) {
            Ok(d) => d,
            Err(Walk::Missing) => return Err(format!("no network config: {} does not exist", dir.display())),
            Err(Walk::Refused(why)) => return Err(format!("CNI conf dir refused: {why}")),
        };
        let entries = config::list(&real).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((seen, Ok(net))) = last.as_ref() {
            if *seen == entries {
                return Ok(net.clone());
            }
        }
        let net = self.load(dir, &entries).map(Arc::new);
        *last = Some((entries, net.clone()));
        net
    }

    fn load(&self, dir: &Path, entries: &[Entry]) -> Result<Network, String> {
        let conf = config::choose(dir, entries, &self.trust)?;
        let at = conf.file.display().to_string();
        let plugins = conf.plugins.iter().map(|p| config::find_plugin(&p.kind, &self.settings.bin_dirs, &self.trust).map_err(|why| format!("{at}: {why}"))).collect::<Result<_, _>>()?;
        Ok(Network { conf, plugins })
    }

    /// Whether a cached CNI ADD result exists on disk for `pod_id`.
    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn has_cache(&self, pod_id: &str) -> bool {
        cache::entry_path(&self.cache_dir, pod_id).map(|p| p.exists()).unwrap_or(false)
    }

    /// Removes the on-disk CNI cache entry for `pod_id` (no-op if absent).
    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn remove_cache(&self, pod_id: &str) -> std::io::Result<()> {
        cache::remove(&self.cache_dir, pod_id)
    }

    /// Runs CNI `ADD` for `req` under the per-pod coordinator lock.
    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn add_pod(
        &self,
        req: &verbs::AddRequest,
        on_spawn: Option<&dyn Fn(u32)>,
    ) -> Result<(Arc<Network>, result::RawResult), verbs::VerbError> {
        self.add_pod_cancellable(req, on_spawn, None)
    }

    /// Cancellable variant of [`add_pod`]: aborts plugin execution if `cancel`
    /// is triggered (e.g. kubelet gRPC deadline exceeded during RunPodSandbox).
    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn add_pod_cancellable(
        &self,
        req: &verbs::AddRequest,
        on_spawn: Option<&dyn Fn(u32)>,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(Arc<Network>, result::RawResult), verbs::VerbError> {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(verbs::VerbError::Exec(exec::ExecError::Cancelled));
        }
        let net = self.network().map_err(verbs::VerbError::Config)?;
        let raw = self.coord.with_pod(&req.container_id, || {
            verbs::add_cancellable(&self.runner, &net, &self.settings.bin_dirs, req, on_spawn, cancel)
        })?;
        Ok((net, raw))
    }

    /// Persists the exact conflist bytes and final raw result for `pod_id` (m2).
    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn cache_pod(
        &self,
        pod_id: &str,
        net: &Network,
        req: &verbs::AddRequest,
        raw: &result::RawResult,
    ) -> std::io::Result<()> {
        let entry = cache::CacheEntry {
            network_name: net.conf.name.clone(),
            cni_version: net.conf.version.to_owned(),
            config_bytes: String::from_utf8_lossy(&net.conf.bytes).into_owned(),
            cni_args: req.cni_args.clone(),
            runtime_config: req.runtime_config.clone(),
            netns: req.netns.clone(),
            raw_result: raw.as_str().to_owned(),
        };
        cache::write(&self.cache_dir, pod_id, &entry)
    }

    /// Runs CNI `DEL` for `pod_id` under the per-pod lock: from the cached
    /// conflist bytes and final result when cached, or on the current conflist
    /// with no `prevResult` when no cache exists. Passes empty `CNI_NETNS` when
    /// the netns pin no longer exists (design.md Q2). Does NOT remove the cache
    /// file; callers remove the cache only after DEL succeeds and netns is unpinned.
    #[cfg(any(target_os = "linux", all(unix, test)))]
    #[allow(dead_code)]
    pub fn del_pod(
        &self,
        pod_id: &str,
        netns_path: &str,
        cni_args: &str,
        runtime_config: &serde_json::Value,
    ) -> Result<(), verbs::VerbError> {
        self.coord.with_pod(pod_id, || {
            match cache::read(&self.cache_dir, pod_id) {
                Ok(Some(entry)) => {
                    let check_path = if !entry.netns.is_empty() { entry.netns.as_str() } else { netns_path };
                    let exists = netns_path_exists(check_path);
                    verbs::del_from_cache(
                        &self.runner,
                        &entry,
                        pod_id,
                        verbs::DEFAULT_IFNAME,
                        exists,
                        &self.settings.bin_dirs,
                        &self.trust,
                    )
                }
                Ok(None) => {
                    let net = match self.network() {
                        Ok(n) => n,
                        Err(_) => return Ok(()),
                    };
                    let exists = netns_path_exists(netns_path);
                    let req = verbs::PodNetRequest {
                        container_id: pod_id.to_owned(),
                        netns: if exists { netns_path.to_owned() } else { String::new() },
                        ifname: verbs::DEFAULT_IFNAME.to_owned(),
                        cni_args: cni_args.to_owned(),
                        runtime_config: runtime_config.clone(),
                        prev_result: None,
                    };
                    verbs::del(&self.runner, &net, &self.settings.bin_dirs, &req)
                }
                Err(e) => Err(verbs::VerbError::Config(format!("read CNI cache for {pod_id}: {e}"))),
            }
        })
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn netns_path_exists(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        // Prefer verified nsfs pin check; fall back to path existence for non-nsfs test paths.
        let p = Path::new(path);
        if crate::daemon::netns::is_verified_pin(p) {
            return true;
        }
        // In unit tests with temp fake netns files, allow regular non-symlink paths outside /run/netns.
        #[cfg(test)]
        if !path.starts_with("/run/netns/") {
            return p.exists();
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        Path::new(path).exists()
    }
}

/// Returns `true` if any plugin in `net` declares `capabilities.portMappings: true`.
pub fn supports_port_mappings(net: &Network) -> bool {
    net.conf.plugins.iter().any(|p| {
        p.conf
            .get("capabilities")
            .and_then(|c| c.get("portMappings"))
            .and_then(|v| v.as_bool())
            == Some(true)
    })
}

/// Parses a Kubernetes bandwidth annotation (`kubernetes.io/ingress-bandwidth`
/// or `kubernetes.io/egress-bandwidth`) into bits per second, validating range
/// (design.md Q2/Q4, matching Kubernetes `bandwidth.ParseBandwidth`).
///
/// Accepts decimal (`k`, `M`, `G`, `T`, `P`, `E`), binary (`Ki`, `Mi`, `Gi`,
/// `Ti`, `Pi`, `Ei`), and plain integer values; rejects negative, zero, empty,
/// or out-of-range values.
pub fn parse_bandwidth_bps(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("bandwidth annotation is empty".into());
    }
    if s.starts_with('-') {
        return Err(format!("bandwidth {raw:?} must be positive"));
    }
    let split = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let (num_str, suffix) = s.split_at(split);
    if num_str.is_empty() || num_str == "." {
        return Err(format!("invalid bandwidth quantity {raw:?}"));
    }
    let mult: u128 = match suffix {
        "" => 1,
        "k" | "K" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        "P" => 1_000_000_000_000_000,
        "E" => 1_000_000_000_000_000_000,
        "Ki" => 1u128 << 10,
        "Mi" => 1u128 << 20,
        "Gi" => 1u128 << 30,
        "Ti" => 1u128 << 40,
        "Pi" => 1u128 << 50,
        "Ei" => 1u128 << 60,
        _ => return Err(format!("unsupported bandwidth suffix in {raw:?}")),
    };
    let bps: u128 = if let Some((whole, frac)) = num_str.split_once('.') {
        if frac.contains('.') {
            return Err(format!("invalid bandwidth quantity {raw:?}"));
        }
        let w: u128 = if whole.is_empty() {
            0
        } else {
            whole.parse().map_err(|_| format!("invalid bandwidth quantity {raw:?}"))?
        };
        let mut frac_val: u128 = 0;
        let mut scale: u128 = 1;
        for ch in frac.chars().take(9) {
            let d = ch.to_digit(10).ok_or_else(|| format!("invalid bandwidth quantity {raw:?}"))? as u128;
            frac_val = frac_val * 10 + d;
            scale *= 10;
        }
        w.checked_mul(mult)
            .and_then(|v| v.checked_add(frac_val.saturating_mul(mult) / scale))
            .ok_or_else(|| format!("bandwidth {raw:?} overflows u64"))?
    } else {
        let w: u128 = num_str.parse().map_err(|_| format!("invalid bandwidth quantity {raw:?}"))?;
        w.checked_mul(mult).ok_or_else(|| format!("bandwidth {raw:?} overflows u64"))?
    };
    if bps == 0 {
        return Err(format!("bandwidth {raw:?} must be > 0"));
    }
    // Kubernetes caps bandwidth annotations at 1e15 bps (1 Pbps) in apiserver;
    // ensure it fits cleanly in u64 (and i64 for Go plugins).
    if bps > i64::MAX as u128 {
        return Err(format!("bandwidth {raw:?} exceeds maximum allowed rate"));
    }
    Ok(bps as u64)
}

/// One validated CRI port mapping ready for CNI `runtimeConfig.portMappings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CniPortMapping {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: &'static str,
    pub host_ip: String,
}

/// Builds the CNI `runtimeConfig` JSON object for a pod (design.md Q2):
/// `portMappings`, `bandwidth` (with burst = `u32::MAX` as containerd does),
/// `dns`, `cgroupPath`, and `io.kubernetes.cri.pod-annotations`.
pub fn build_runtime_config(
    port_mappings: &[CniPortMapping],
    annotations: &std::collections::HashMap<String, String>,
    dns_servers: &[String],
    dns_searches: &[String],
    dns_options: &[String],
    cgroup_path: &str,
) -> Result<serde_json::Value, String> {
    use serde_json::{Map, Value, json};

    let mut rc = Map::new();

    if !port_mappings.is_empty() {
        let arr: Vec<Value> = port_mappings
            .iter()
            .filter(|pm| pm.host_port != 0)
            .map(|pm| {
                let mut m = Map::new();
                m.insert("hostPort".into(), json!(pm.host_port));
                m.insert("containerPort".into(), json!(pm.container_port));
                m.insert("protocol".into(), json!(pm.protocol));
                if !pm.host_ip.is_empty() {
                    m.insert("hostIP".into(), json!(pm.host_ip));
                }
                Value::Object(m)
            })
            .collect();
        if !arr.is_empty() {
            rc.insert("portMappings".into(), Value::Array(arr));
        }
    }

    let ingress = annotations
        .get("kubernetes.io/ingress-bandwidth")
        .filter(|v| !v.trim().is_empty())
        .map(|v| parse_bandwidth_bps(v))
        .transpose()?;
    let egress = annotations
        .get("kubernetes.io/egress-bandwidth")
        .filter(|v| !v.trim().is_empty())
        .map(|v| parse_bandwidth_bps(v))
        .transpose()?;
    if ingress.is_some() || egress.is_some() {
        let mut bw = Map::new();
        if let Some(rate) = ingress {
            bw.insert("ingressRate".into(), json!(rate));
            bw.insert("ingressBurst".into(), json!(u32::MAX));
        }
        if let Some(rate) = egress {
            bw.insert("egressRate".into(), json!(rate));
            bw.insert("egressBurst".into(), json!(u32::MAX));
        }
        rc.insert("bandwidth".into(), Value::Object(bw));
    }

    if !dns_servers.is_empty() || !dns_searches.is_empty() || !dns_options.is_empty() {
        rc.insert(
            "dns".into(),
            json!({
                "servers": dns_servers,
                "searches": dns_searches,
                "options": dns_options,
            }),
        );
    }

    if !cgroup_path.is_empty() {
        rc.insert("cgroupPath".into(), json!(cgroup_path));
    }

    if !annotations.is_empty() {
        let ann: Map<String, Value> = annotations.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect();
        rc.insert("io.kubernetes.cri.pod-annotations".into(), Value::Object(ann));
    }

    Ok(Value::Object(rc))
}

/// Reloads the network whenever the conf dir changes (create,
/// close-after-write, move in or out, delete). A conf dir that does not
/// exist yet is looked for again every few seconds.
#[cfg(target_os = "linux")]
pub fn watch(cni: std::sync::Weak<Cni>) {
    use std::os::unix::ffi::OsStrExt;
    let spawned = std::thread::Builder::new().name("kiri-cni-watch".into()).spawn(move || {
        // SAFETY: plain syscalls on a descriptor this thread owns.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let mask = libc::IN_CREATE | libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM | libc::IN_DELETE | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF | libc::IN_ATTRIB;
        let mut wd = -1;
        let mut buf = [0u8; 4096];
        loop {
            let Some(cni) = cni.upgrade() else { break };
            if wd < 0 {
                if let Ok(real) = config::resolve(&cni.settings.conf_dir, &cni.trust) {
                    if let Ok(path) = std::ffi::CString::new(real.as_os_str().as_bytes()) {
                        wd = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) };
                    }
                }
            }
            let _ = cni.network();
            drop(cni);
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut pfd, 1, 5000) } > 0 {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                // The dir went away or moved: watch it again where it is.
                let gone = libc::IN_IGNORED | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;
                let mut at = 0usize;
                while n > 0 && at + std::mem::size_of::<libc::inotify_event>() <= n as usize {
                    // SAFETY: the kernel wrote whole events into buf.
                    let ev = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(at).cast::<libc::inotify_event>()) };
                    if ev.mask & gone != 0 && wd >= 0 {
                        unsafe { libc::inotify_rm_watch(fd, wd) };
                        wd = -1;
                    }
                    at += std::mem::size_of::<libc::inotify_event>() + ev.len as usize;
                }
                // Let a burst of writes settle before reading the files.
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        unsafe { libc::close(fd) };
    });
    drop(spawned);
}

#[cfg(test)]
mod tests;

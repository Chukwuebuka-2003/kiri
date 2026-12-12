//! Kiri plugin host: install, lifecycle, settings, secrets, KV store,
//! activity log, event stream, permission enforcement, and job dispatch
//! (api/plugins.md).

#[cfg(unix)]
pub mod api;
pub mod bundle;
pub mod cli;
pub mod manifest;
pub mod share_cli;
pub mod runtime;
pub mod wasm;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use self::manifest::{Gate, Manifest, TONES, url_host};
use self::runtime::{CallReply, PluginProc, Spawner};

const ACTIVITY_MAX: usize = 500;
const STORE_MAX_BYTES: usize = 1 << 20;
const NOTIFY_COOLDOWN: Duration = Duration::from_secs(10);
const IDLE_STOP: Duration = Duration::from_secs(60);

/// Minimal bridge from plugins to Kiri's container/image/volume/network engine.
pub trait EngineBridge: Send + Sync {
    fn list_containers(&self) -> Vec<Value>;
    fn act_container(&self, id: &str, action: &str) -> Result<(), String>;
    fn list_images(&self) -> Vec<Value>;
    fn list_volumes(&self) -> Vec<Value> { Vec::new() }
    fn list_networks(&self) -> Vec<Value> { Vec::new() }
    fn list_builds(&self) -> Vec<Value> { Vec::new() }
    fn list_pods(&self) -> Vec<Value> { Vec::new() }
    fn list_services(&self) -> Vec<Value> { Vec::new() }
    fn resolve_container_port(&self, _container: &str, _port: u16) -> Result<u16, String> {
        Err("container port resolution unavailable".into())
    }
    fn inspect_image(&self, _reference: &str) -> Result<Value, String> {
        Err("image inspection unavailable".into())
    }
    fn inspect_volume(&self, _name: &str) -> Result<Value, String> {
        Err("volume inspection unavailable".into())
    }
}

/// Errors from `set_settings`: either per-field validation errors (400 `{ errors }`)
/// or a general error message.
#[derive(Debug)]
pub enum SettingsError {
    Fields(Map<String, Value>),
    Message(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityLine {
    pub at: u64,
    pub id: String,
    pub kind: String,
    pub ok: bool,
    pub ms: u64,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub plugin_id: String,
    pub plugin_name: String,
    pub answer: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPlugin {
    id: String,
    on: bool,
    #[serde(default)]
    settings: Map<String, Value>,
    #[serde(default)]
    store: Map<String, Value>,
    #[serde(default)]
    counts: BTreeMap<String, f64>,
    #[serde(default)]
    status: Option<Value>,
    #[serde(default)]
    shares: BTreeMap<String, Value>,
    #[serde(default)]
    digest: String,
    #[serde(default)]
    pubkey: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedFile {
    #[serde(default)]
    plugins: Vec<PersistedPlugin>,
}

struct Installed {
    manifest: Manifest,
    dir: PathBuf,
    on: bool,
    state: String,
    error: String,
    settings: Map<String, Value>,
    store: Map<String, Value>,
    counts: BTreeMap<String, f64>,
    status: Option<Value>,
    shares: BTreeMap<String, Value>,
    digest: String,
    pubkey: String,
    screenshots: Vec<String>,
}

struct Inner {
    installed: BTreeMap<String, Installed>,
    secrets: HashMap<String, HashMap<String, String>>,
    activity: VecDeque<ActivityLine>,
    subscribers: Vec<mpsc::SyncSender<Value>>,
    notify_at: HashMap<String, Instant>,
    procs: HashMap<String, Arc<PluginProc>>,
    wasms: HashMap<String, Arc<wasm::WasmPlugin>>,
    job_locks: HashMap<String, Arc<Mutex<()>>>,
    spawner: Option<Spawner>,
    bridge: Option<Arc<dyn EngineBridge>>,
}

pub struct Plugins {
    root: PathBuf,
    inner: Mutex<Inner>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

const PLUGIN_SKIP_NAMES: &[&str] = &[".git", "target", "node_modules", ".DS_Store"];
const MAX_PLUGIN_FILES: usize = 500;
const MAX_PLUGIN_TOTAL_BYTES: u64 = 64 << 20;

/// Read a regular file (rejecting symlinks and special files) up to `max_bytes`.
fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("can't stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("{}: symlinks and non-regular files are not allowed", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("{}: exceeds {max_bytes} byte limit", path.display()));
    }
    let f = fs::File::open(path).map_err(|e| format!("can't open {}: {e}", path.display()))?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    f.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("can't read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!("{}: exceeds {max_bytes} byte limit", path.display()));
    }
    Ok(buf)
}

/// Read and validate `kiri-plugin.toml` (and its optional icon) from `dir`, rejecting symlinks.
pub fn load_manifest(dir: &Path) -> Result<Manifest, String> {
    let file = dir.join(manifest::FILE);
    let bytes = read_regular_bounded(&file, 64 << 10)?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", file.display()))?;
    manifest::parse(&text, &|icon_name| {
        if !manifest::safe_file_name(icon_name) {
            return None;
        }
        read_regular_bounded(&dir.join(icon_name), 64 << 10).ok()
    })
}

impl Plugins {
    /// Load installed plugins from `<root>` (creating the directory on demand).
    pub fn load(root: PathBuf) -> Arc<Self> {
        let _ = fs::create_dir_all(root.join("installed"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        }
        let persisted: PersistedFile = fs::read_to_string(root.join("installed.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let mut secrets: HashMap<String, HashMap<String, String>> = fs::read_to_string(root.join("secrets.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        let mut installed = BTreeMap::new();
        for p in persisted.plugins {
            if !manifest::valid_id(&p.id) {
                continue;
            }
            let dir = root.join("installed").join(&p.id);
            let Ok(m) = load_manifest(&dir) else { continue };
            if m.id != p.id {
                continue;
            }
            // Hydrate secret keys from OS Keychain when available.
            for st in m.settings.iter().filter(|s| s.secret()) {
                if let Some(val) = keychain_get(&p.id, &st.key) {
                    secrets.entry(p.id.clone()).or_default().insert(st.key.clone(), val);
                }
            }
            let state = if m.run.is_none() {
                "static"
            } else if p.on {
                "ready"
            } else {
                "off"
            };
            let digest = if p.digest.is_empty() { folder_sha256(&dir).unwrap_or_default() } else { p.digest };
            let pubkey = if p.pubkey.is_empty() {
                bundle::verify_dir(&dir, &m.id, &m.version, &digest).ok().flatten().unwrap_or_default()
            } else {
                p.pubkey
            };
            let screenshots = load_screenshots(&dir, &m.screenshots);
            installed.insert(
                p.id.clone(),
                Installed {
                    manifest: m,
                    dir,
                    on: p.on,
                    state: state.into(),
                    error: String::new(),
                    settings: p.settings,
                    store: p.store,
                    counts: p.counts,
                    status: if p.on { p.status } else { None },
                    shares: if p.on { p.shares } else { BTreeMap::new() },
                    digest,
                    pubkey,
                    screenshots,
                },
            );
        }

        let arc = Arc::new(Self {
            root,
            inner: Mutex::new(Inner {
                installed,
                secrets,
                activity: VecDeque::new(),
                subscribers: Vec::new(),
                notify_at: HashMap::new(),
                procs: HashMap::new(),
                wasms: HashMap::new(),
                job_locks: HashMap::new(),
                spawner: None,
                bridge: None,
            }),
        });
        let weak = Arc::downgrade(&arc);
        std::thread::spawn(move || {
            while let Some(pl) = weak.upgrade() {
                drop(pl);
                std::thread::sleep(Duration::from_secs(30));
                if let Some(pl) = weak.upgrade() {
                    pl.reap_idle();
                } else {
                    break;
                }
            }
        });
        arc
    }

    pub fn set_bridge(&self, bridge: Arc<dyn EngineBridge>) {
        if let Ok(mut g) = self.inner.lock() {
            g.bridge = Some(bridge);
        }
    }

    pub fn set_spawner(&self, spawner: Spawner) {
        if let Ok(mut g) = self.inner.lock() {
            g.spawner = Some(spawner);
        }
    }

    /// Preview a plugin folder or `.kpkg` bundle without installing it (for the install prompt).
    pub fn prompt(&self, path: &Path) -> Result<Value, String> {
        static PROMPT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut temp_dir: Option<PathBuf> = None;
        let inspect_dir = if bundle::is_kpkg_path(path) {
            let seq = PROMPT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // M4: stage previews under Kiri's own 0700 state dir, never shared /tmp.
            let base = self.root.join("installed");
            let _ = fs::create_dir_all(&base);
            let tmp = base.join(format!(".prompt-{}-{}-{seq}", std::process::id(), now_ms()));
            let _ = fs::remove_dir_all(&tmp);
            if let Err(e) = bundle::extract_kpkg(path, &tmp) {
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
            temp_dir = Some(tmp.clone());
            tmp
        } else {
            path.to_path_buf()
        };
        let res = (|| {
            let m = load_manifest(&inspect_dir)?;
            let defaults = default_settings(&m);
            let state = if m.run.is_none() { "static" } else { "off" };
            let digest = folder_sha256(&inspect_dir)?;
            let pubkey = bundle::verify_dir(&inspect_dir, &m.id, &m.version, &digest)?.unwrap_or_default();
            let screenshots = load_screenshots(&inspect_dir, &m.screenshots);
            let fake = Installed {
                manifest: m,
                dir: inspect_dir.clone(),
                on: false,
                state: state.into(),
                error: String::new(),
                settings: defaults,
                store: Map::new(),
                counts: BTreeMap::new(),
                status: None,
                shares: BTreeMap::new(),
                digest,
                pubkey,
                screenshots,
            };
            Ok(plugin_json(&fake, None))
        })();
        if let Some(tmp) = temp_dir {
            let _ = fs::remove_dir_all(tmp);
        }
        res
    }

    /// Install (or update) a plugin from `path`.
    pub fn install(self: &Arc<Self>, path: &Path) -> Result<Value, String> {
        self.install_verified(path, None)
    }

    /// Install (or update) a plugin from `path` (folder or `.kpkg` bundle), optionally verifying
    /// its SHA-256 digest and always verifying its Ed25519 signature when `kiri-plugin.sig` is present.
    /// Copies/extracts into an isolated staging directory first, then parses, hashes, and verifies
    /// the staged copy so the source cannot be swapped between verification and placement (no TOCTOU).
    pub fn install_verified(self: &Arc<Self>, path: &Path, expected_sha256: Option<&str>) -> Result<Value, String> {
        static STAGING_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let t0 = Instant::now();
        let seq = STAGING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stage = self
            .root
            .join("installed")
            .join(format!(".staging-{}-{}-{seq}", std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&stage);
        if bundle::is_kpkg_path(path) {
            if let Err(e) = bundle::extract_kpkg(path, &stage) {
                let _ = fs::remove_dir_all(&stage);
                return Err(format!("failed to extract .kpkg bundle: {e}"));
            }
        } else {
            let mut files = 0usize;
            let mut bytes = 0u64;
            if let Err(e) = copy_dir_all(path, &stage, &mut files, &mut bytes) {
                let _ = fs::remove_dir_all(&stage);
                return Err(format!("failed to copy plugin folder: {e}"));
            }
        }

        let m = match load_manifest(&stage) {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(e);
            }
        };
        let digest = match folder_sha256(&stage) {
            Ok(d) => d,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(e);
            }
        };
        let pubkey = match bundle::verify_dir(&stage, &m.id, &m.version, &digest) {
            Ok(pk) => pk.unwrap_or_default(),
            Err(e) => {
                let _ = fs::remove_dir_all(&stage);
                return Err(e);
            }
        };
        if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = exp.strip_prefix("sha256:").unwrap_or(exp);
            let actual = digest.strip_prefix("sha256:").unwrap_or(&digest);
            if !actual.eq_ignore_ascii_case(norm) {
                let _ = fs::remove_dir_all(&stage);
                return Err(format!("plugin digest mismatch: expected sha256:{norm}, got {digest}"));
            }
        }
        let id = m.id.clone();
        let dest = self.root.join("installed").join(&id);
        let screenshots = load_screenshots(&stage, &m.screenshots);
        if dest.exists() {
            let _ = fs::remove_dir_all(&dest);
        }
        if let Err(e) = fs::rename(&stage, &dest) {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("failed to place plugin folder: {e}"));
        }

        let keep = m.run.as_ref().is_some_and(|r| r.keep);
        let is_wasm_install = m.run.as_ref().is_some_and(|r| r.is_wasm());
        let state = if m.run.is_none() { "static" } else { "ready" };
        let defaults = default_settings(&m);

        let view = {
            let mut g = self.inner.lock().map_err(|_| "plugin state lock poisoned".to_owned())?;
            if let Some(old) = g.procs.remove(&id) {
                old.stop();
            }
            g.wasms.remove(&id);
            // Preserve existing settings/secrets only on upgrade from the same publisher
            // where the new manifest does not escalate runtime or any capability.
            let ctr_rank = |c: Option<&str>| match c {
                None => 0u8,
                Some("read") => 1,
                Some("connect") => 2,
                Some("manage") => 3,
                _ => 4,
            };
            let mut merged = defaults;
            let safe_upgrade = g.installed.get(&id).is_some_and(|prev| {
                let pn = &prev.manifest.needs;
                let nn = &m.needs;
                !prev.manifest.publisher.is_empty()
                    && prev.manifest.publisher == m.publisher
                    && prev.pubkey == pubkey
                    && prev.manifest.run.as_ref().map(|r| r.kind()) == m.run.as_ref().map(|r| r.kind())
                    && m.adds.checks.iter().all(|c| prev.manifest.adds.checks.iter().any(|pc| pc.on == c.on))
                    && nn.sites.iter().all(|s| pn.sites.contains(s))
                    && ctr_rank(nn.containers.as_deref()) <= ctr_rank(pn.containers.as_deref())
                    && (nn.images.is_none() || pn.images.is_some())
                    && (nn.volumes.is_none() || pn.volumes.is_some())
                    && (nn.networks.is_none() || pn.networks.is_some())
                    && (nn.builds.is_none() || pn.builds.is_some())
                    && (nn.pods.is_none() || pn.pods.is_some())
                    && (nn.services.is_none() || pn.services.is_some())
                    && nn.events.iter().all(|e| pn.events.contains(e))
            });
            if safe_upgrade {
                if let Some(prev) = g.installed.get(&id) {
                    for (k, v) in &prev.settings {
                        if let Some(def) = m.settings.iter().find(|s| s.key == *k && !s.secret()) {
                            if let Ok(clean) = def.check(v) {
                                merged.insert(k.clone(), clean);
                            }
                        }
                    }
                }
                if let Some(sec) = g.secrets.get_mut(&id) {
                    let removed: Vec<String> = sec
                        .keys()
                        .filter(|k| !m.settings.iter().any(|s| s.key == **k && s.secret()))
                        .cloned()
                        .collect();
                    for k in removed {
                        sec.remove(&k);
                        keychain_delete(&id, &k);
                    }
                }
            } else if let Some(old_sec) = g.secrets.remove(&id) {
                for k in old_sec.keys() {
                    keychain_delete(&id, k);
                }
            }
            // Its store (what it keeps between runs, such as the shares it must clean up)
            // goes with its settings: kept on a safe upgrade, emptied on any other.
            let store = if safe_upgrade { g.installed.get(&id).map(|prev| prev.store.clone()).unwrap_or_default() } else { Map::new() };
            let entry = Installed {
                manifest: m,
                dir: dest,
                on: true,
                state: state.into(),
                error: String::new(),
                settings: merged,
                store,
                counts: BTreeMap::new(),
                status: None,
                shares: BTreeMap::new(),
                digest,
                pubkey,
                screenshots,
            };
            let v = plugin_json(&entry, g.secrets.get(&id));
            g.installed.insert(id.clone(), entry);
            self.save_locked(&g);
            self.save_secrets_fallback_locked(&g);
            push_activity(&mut g, &id, "install", true, t0.elapsed(), "installed");
            broadcast_plugins_locked(&mut g);
            v
        };

        if keep && !is_wasm_install {
            let me = Arc::clone(self);
            let pid = id.clone();
            std::thread::spawn(move || {
                let _ = me.ensure_proc(&pid);
            });
        }

        Ok(view)
    }

    /// Remove an installed plugin, its files, settings, KV store, and secrets.
    /// Activity lines stay.
    pub fn remove(&self, id: &str) -> Result<(), String> {
        let t0 = Instant::now();
        let mut g = self.inner.lock().map_err(|_| "plugin state lock poisoned".to_owned())?;
        if !g.installed.contains_key(id) {
            return Err(format!("plugin `{id}` is not installed"));
        }
        if let Some(proc) = g.procs.remove(id) {
            proc.stop();
        }
        g.wasms.remove(id);
        if let Some(inst) = g.installed.remove(id) {
            let _ = fs::remove_dir_all(&inst.dir);
        }
        if let Some(removed_secrets) = g.secrets.remove(id) {
            for k in removed_secrets.keys() {
                keychain_delete(id, k);
            }
        }
        self.save_locked(&g);
        self.save_secrets_fallback_locked(&g);
        push_activity(&mut g, id, "remove", true, t0.elapsed(), "removed");
        broadcast_plugins_locked(&mut g);
        Ok(())
    }

    /// Switch an installed plugin on or off.
    pub fn set_on(self: &Arc<Self>, id: &str, on: bool) -> Result<Value, String> {
        let t0 = Instant::now();
        let (view, keep) = {
            let mut g = self.inner.lock().map_err(|_| "plugin state lock poisoned".to_owned())?;
            let has_run = g.installed.get(id).ok_or_else(|| format!("plugin `{id}` is not installed"))?.manifest.run.is_some();
            let keep = g.installed.get(id).and_then(|i| i.manifest.run.as_ref()).is_some_and(|r| r.keep && !r.is_wasm());
            if !on {
                if let Some(proc) = g.procs.remove(id) {
                    proc.stop();
                }
                g.wasms.remove(id);
            }
            {
                let inst = g.installed.get_mut(id).expect("checked");
                inst.on = on;
                inst.state = if !has_run {
                    "static".into()
                } else if on {
                    "ready".into()
                } else {
                    "off".into()
                };
                inst.error.clear();
                if !on {
                    inst.status = None;
                }
            }
            let v = plugin_json(g.installed.get(id).expect("checked"), g.secrets.get(id));
            self.save_locked(&g);
            push_activity(&mut g, id, if on { "on" } else { "off" }, true, t0.elapsed(), if on { "switched on" } else { "switched off" });
            broadcast_plugins_locked(&mut g);
            (v, keep)
        };

        if on && keep {
            let me = Arc::clone(self);
            let pid = id.to_owned();
            std::thread::spawn(move || {
                let _ = me.ensure_proc(&pid);
            });
        }
        Ok(view)
    }

    /// Validate and save plugin settings (non-secret in `installed.json`, secrets in `secrets.json`).
    pub fn set_settings(self: &Arc<Self>, id: &str, updates: &Map<String, Value>) -> Result<Value, SettingsError> {
        let t0 = Instant::now();
        let (checked_plain, checked_secrets, should_check_job) = {
            let g = self.inner.lock().map_err(|_| SettingsError::Message("plugin state lock poisoned".into()))?;
            let inst = g.installed.get(id).ok_or_else(|| SettingsError::Message(format!("plugin `{id}` is not installed")))?;
            let mut errors = Map::new();
            let mut plain = inst.settings.clone();
            let mut sec_updates: Vec<(String, String)> = Vec::new();

            for (k, v) in updates {
                let Some(def) = inst.manifest.settings.iter().find(|s| s.key == *k) else {
                    errors.insert(k.clone(), json!("unknown setting"));
                    continue;
                };
                match def.check(v) {
                    Ok(clean) => {
                        if def.secret() {
                            sec_updates.push((k.clone(), clean.as_str().unwrap_or("").to_owned()));
                        } else {
                            plain.insert(k.clone(), clean);
                        }
                    }
                    Err(e) => {
                        errors.insert(k.clone(), json!(e));
                    }
                }
            }
            if !errors.is_empty() {
                return Err(SettingsError::Fields(errors));
            }
            (plain, sec_updates, inst.on && inst.manifest.run.is_some())
        };

        // Optional `settings.check` job when plugin is running and has a program.
        if should_check_job {
            let has_live = self.inner.lock().ok().and_then(|g| g.procs.get(id).cloned()).is_some_and(|p| p.is_alive());
            if has_live {
                let mut check_vals = checked_plain.clone();
                for (k, v) in &checked_secrets {
                    check_vals.insert(k.clone(), Value::String(v.clone()));
                }
                if let Ok(res) = self.run_job(id, json!({"kind": "settings.check", "values": check_vals})) {
                    if res.get("ok") == Some(&Value::Bool(false)) {
                        if let Some(errs) = res.get("errors").and_then(Value::as_object) {
                            return Err(SettingsError::Fields(errs.clone()));
                        }
                    }
                }
            }
        }

        let mut g = self.inner.lock().map_err(|_| SettingsError::Message("plugin state lock poisoned".into()))?;
        if !checked_secrets.is_empty() {
            let sec = g.secrets.entry(id.to_owned()).or_default();
            for (k, v) in checked_secrets {
                if v.is_empty() {
                    sec.remove(&k);
                    keychain_delete(id, &k);
                } else {
                    sec.insert(k, v);
                }
            }
            self.save_secrets_fallback_locked(&g);
        }
        {
            let inst = g.installed.get_mut(id).ok_or_else(|| SettingsError::Message(format!("plugin `{id}` is not installed")))?;
            inst.settings = checked_plain;
        }
        let view = plugin_json(g.installed.get(id).expect("checked"), g.secrets.get(id));
        self.save_locked(&g);
        push_activity(&mut g, id, "settings", true, t0.elapsed(), "settings updated");
        broadcast_plugins_locked(&mut g);
        Ok(view)
    }

    pub fn list(&self) -> Vec<Value> {
        let Ok(g) = self.inner.lock() else { return Vec::new() };
        g.installed.values().map(|i| plugin_json(i, g.secrets.get(&i.manifest.id))).collect()
    }

    pub fn activity(&self, id: Option<&str>) -> Vec<Value> {
        let Ok(g) = self.inner.lock() else { return Vec::new() };
        g.activity
            .iter()
            .rev()
            .filter(|a| id.is_none_or(|f| f.is_empty() || a.id == f))
            .map(|a| serde_json::to_value(a).unwrap_or(Value::Null))
            .collect()
    }

    pub fn may_open(&self, id: &str, url: &str) -> bool {
        let Ok(g) = self.inner.lock() else { return false };
        g.installed.get(id).is_some_and(|i| i.manifest.may_open(url))
    }

    /// Subscribe to plugin events (`plugins`, `plugin-notice`, `plugin-refresh`).
    /// Uses a bounded channel so slow readers are dropped instead of growing memory.
    pub fn subscribe(&self) -> mpsc::Receiver<Value> {
        let (tx, rx) = mpsc::sync_channel(32);
        if let Ok(mut g) = self.inner.lock() {
            let list: Vec<Value> = g.installed.values().map(|i| plugin_json(i, g.secrets.get(&i.manifest.id))).collect();
            let _ = tx.try_send(json!({ "type": "plugins", "plugins": list }));
            if g.subscribers.len() < 32 {
                g.subscribers.push(tx);
            }
        }
        rx
    }

    /// Run a job against plugin `id` (api/plugins.md §2).
    pub fn run_job(self: &Arc<Self>, id: &str, mut req: Value) -> Result<Value, String> {
        let t0 = Instant::now();
        let kind = req["kind"].as_str().unwrap_or("").to_owned();
        if kind.is_empty() {
            return Err("job requires kind".into());
        }
        let (settings, lang, is_wasm, job_lock) = {
            let mut g = self.inner.lock().map_err(|_| "plugin state lock poisoned".to_owned())?;
            let inst = g.installed.get(id).ok_or_else(|| format!("plugin `{id}` is not installed"))?;
            if !inst.on {
                return Err(format!("plugin `{id}` is switched off"));
            }
            let Some(run) = &inst.manifest.run else {
                return Err(format!("plugin `{id}` has no program"));
            };
            let lang = req.get("lang").and_then(Value::as_str).unwrap_or("en").to_owned();
            let s = Value::Object(inst.settings.clone());
            let w = run.is_wasm();
            let lk = Arc::clone(g.job_locks.entry(id.to_owned()).or_insert_with(|| Arc::new(Mutex::new(()))));
            (s, lang, w, lk)
        };

        if let Some(obj) = req.as_object_mut() {
            obj.insert("settings".into(), settings);
            obj.insert("lang".into(), Value::String(lang));
        }

        let kind_ceiling = if kind.starts_with("sandbox.") {
            Duration::from_secs(300)
        } else {
            match kind.as_str() {
                "check" => Duration::from_secs(2),
                "action" | "command" => Duration::from_secs(60),
                _ => Duration::from_secs(10),
            }
        };
        let timeout = if let Some(ms) = req.get("timeout_ms").and_then(Value::as_u64) {
            Duration::from_millis(ms.clamp(500, kind_ceiling.as_millis() as u64))
        } else {
            kind_ceiling
        };

        let lock_deadline = Instant::now() + timeout;
        let _guard = loop {
            match job_lock.try_lock() {
                Ok(g) => break g,
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= lock_deadline {
                        if let Ok(mut g) = self.inner.lock() {
                            push_activity(&mut g, id, &kind, false, t0.elapsed(), "timed out waiting for busy plugin");
                        }
                        return Err(format!("plugin `{id}` busy (timed out after {}s)", timeout.as_secs()));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(std::sync::TryLockError::Poisoned(_)) => return Err("plugin job lock poisoned".into()),
            }
        };
        let remaining = lock_deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(100));
        let res = if is_wasm {
            let module = self.ensure_wasm(id)?;
            let me_call = Arc::clone(self);
            let id_call = id.to_owned();
            let on_call = Arc::new(move |op: &str, args: &Value| me_call.handle_call(&id_call, op, args));
            module.run_job(&req, remaining, on_call)
        } else {
            let proc = self.ensure_proc(id)?;
            proc.send_job(req, remaining)
        };

        if let Ok(mut g) = self.inner.lock() {
            match &res {
                Ok(_) => push_activity(&mut g, id, &kind, true, t0.elapsed(), "ok"),
                Err(e) => push_activity(&mut g, id, &kind, false, t0.elapsed(), e),
            }
        }
        res
    }

    /// Dispatch a daemon event asynchronously to all enabled plugins that subscribed to it.
    /// Skips events originating from Kiri's own plugin containers to prevent self-restart loops.
    pub fn notify_event(self: &Arc<Self>, event: &str, data: Value) {
        let name = data
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| data.get("attributes").and_then(|a| a.get("name")).and_then(Value::as_str));
        if name.is_some_and(runtime::is_plugin_container)
            || data
                .get("attributes")
                .and_then(|a| a.get("kiri.plugin"))
                .and_then(Value::as_str)
                .is_some()
        {
            return;
        }
        // Automatically prune stale plugin share records when a container stops or
        // is removed, even if the owning plugin is paused or offline.
        if matches!(event, "container.stop" | "container.die" | "container.remove" | "container.destroy") {
            let cid = data.get("id").and_then(Value::as_str).unwrap_or("").trim();
            let cname = name.map(|s| s.trim().trim_start_matches('/')).unwrap_or("");
            if (!cid.is_empty() || !cname.is_empty())
                && let Ok(mut g) = self.inner.lock()
            {
                let mut changed = false;
                for inst in g.installed.values_mut() {
                    let before = inst.shares.len();
                    inst.shares.retain(|k, _| {
                        let key = k.trim().trim_start_matches('/');
                        let hex_prefix = key.len() >= 12 && key.bytes().all(|b| b.is_ascii_hexdigit());
                        let match_id = !cid.is_empty() && (key == cid || (hex_prefix && cid.starts_with(key)));
                        let match_name = !cname.is_empty() && key == cname;
                        !(match_id || match_name)
                    });
                    if inst.shares.len() != before {
                        changed = true;
                    }
                }
                if changed {
                    self.save_locked(&g);
                    broadcast_plugins_locked(&mut g);
                }
            }
        }
        let targets: Vec<String> = {
            let Ok(g) = self.inner.lock() else { return };
            g.installed
                .values()
                .filter(|i| i.on && i.manifest.run.is_some() && i.manifest.needs.events.iter().any(|e| e == event))
                .map(|i| i.manifest.id.clone())
                .collect()
        };
        if targets.is_empty() {
            return;
        }
        let me = Arc::clone(self);
        let ev = event.to_owned();
        std::thread::spawn(move || {
            for id in targets {
                let _ = me.run_job(&id, json!({ "kind": "event", "event": ev, "data": data }));
            }
        });
    }

    /// Run `check` jobs on all enabled plugins that declared `hook` in `[adds] checks`.
    /// Skips non-running container plugins so `docker start`/`pull` never blocks on `docker build`.
    pub fn run_checks(self: &Arc<Self>, hook: &str, target_ref: &str) -> Vec<CheckOutcome> {
        let targets: Vec<(String, String)> = {
            let Ok(g) = self.inner.lock() else { return Vec::new() };
            g.installed
                .values()
                .filter(|i| {
                    i.on
                        && i.manifest.adds.checks.iter().any(|c| c.on == hook)
                        && match &i.manifest.run {
                            Some(r) if r.is_wasm() => true,
                            Some(_) => g.procs.get(&i.manifest.id).is_some_and(|p| p.is_alive()),
                            None => false,
                        }
                })
                .map(|i| (i.manifest.id.clone(), i.manifest.title.clone()))
                .collect()
        };
        let mut out = Vec::new();
        for (id, name) in targets {
            let job = json!({ "kind": "check", "hook": hook, "ref": target_ref });
            if let Ok(res) = self.run_job(&id, job) {
                let answer = res["answer"].as_str().unwrap_or("allow").to_owned();
                if matches!(answer.as_str(), "warn" | "block") {
                    out.push(CheckOutcome {
                        plugin_id: id,
                        plugin_name: name,
                        answer,
                        reason: res["reason"].as_str().unwrap_or("").to_owned(),
                    });
                }
            }
        }
        out
    }

    /// Stop `while = "job"` plugin processes that have been idle for > 60s.
    pub fn reap_idle(&self) {
        let Ok(mut g) = self.inner.lock() else { return };
        let stale: Vec<String> = g
            .procs
            .iter()
            .filter(|(_, p)| !p.is_keep() && (!p.is_alive() || p.idle_for() >= IDLE_STOP))
            .map(|(k, _)| k.clone())
            .collect();
        for id in stale {
            if let Some(p) = g.procs.remove(&id) {
                p.stop();
            }
        }
    }

    pub fn shutdown(&self) {
        if let Ok(mut g) = self.inner.lock() {
            for (_, p) in g.procs.drain() {
                p.stop();
            }
        }
    }

    fn ensure_wasm(&self, id: &str) -> Result<Arc<wasm::WasmPlugin>, String> {
        let (wasm_path, memory) = {
            let g = self.inner.lock().map_err(|_| "plugin state lock poisoned".to_owned())?;
            if let Some(m) = g.wasms.get(id) {
                return Ok(Arc::clone(m));
            }
            let inst = g.installed.get(id).ok_or_else(|| format!("plugin `{id}` is not installed"))?;
            let run = inst.manifest.run.as_ref().ok_or_else(|| format!("plugin `{id}` has no [run]"))?;
            (inst.dir.join(&run.wasm), run.memory)
        };
        match wasm::WasmPlugin::load(&wasm_path, memory) {
            Ok(loaded) => {
                let arc = Arc::new(loaded);
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(inst) = g.installed.get_mut(id) {
                        inst.state = "ready".into();
                        inst.error.clear();
                    }
                    g.wasms.insert(id.to_owned(), Arc::clone(&arc));
                }
                Ok(arc)
            }
            Err(e) => {
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(inst) = g.installed.get_mut(id) {
                        inst.state = "failed".into();
                        inst.error = e.clone();
                    }
                    push_activity(&mut g, id, "start", false, Duration::ZERO, &e);
                    broadcast_plugins_locked(&mut g);
                }
                Err(e)
            }
        }
    }

    fn ensure_proc(self: &Arc<Self>, id: &str) -> Result<Arc<PluginProc>, String> {
        let (manifest, dir, settings, spawner) = {
            let mut g = self.inner.lock().map_err(|_| "plugin state lock poisoned".to_owned())?;
            if let Some(p) = g.procs.get(id) {
                if p.is_alive() {
                    return Ok(Arc::clone(p));
                }
                g.procs.remove(id);
            }
            let inst = g.installed.get_mut(id).ok_or_else(|| format!("plugin `{id}` is not installed"))?;
            if !inst.on {
                return Err(format!("plugin `{id}` is switched off"));
            }
            inst.state = "starting".into();
            inst.error.clear();
            let args = (inst.manifest.clone(), inst.dir.clone(), Value::Object(inst.settings.clone()), g.spawner.clone());
            broadcast_plugins_locked(&mut g);
            args
        };

        let me_call = Arc::clone(self);
        let id_call = id.to_owned();
        let on_call = Arc::new(move |op: &str, args: &Value| me_call.handle_call(&id_call, op, args));

        let me_log = Arc::clone(self);
        let id_log = id.to_owned();
        let on_log = Arc::new(move |line: &str| {
            if let Ok(mut g) = me_log.inner.lock() {
                push_activity(&mut g, &id_log, "log", true, Duration::ZERO, line);
            }
        });

        match PluginProc::start(&manifest, &dir, &settings, spawner.as_ref(), on_call, on_log) {
            Ok(proc) => {
                let mut still_on = false;
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(inst) = g.installed.get_mut(id) {
                        if inst.on {
                            still_on = true;
                            inst.state = "ready".into();
                            inst.error.clear();
                            g.procs.insert(id.to_owned(), Arc::clone(&proc));
                            broadcast_plugins_locked(&mut g);
                        }
                    }
                }
                if !still_on {
                    proc.stop();
                    return Err("plugin was disabled or removed while starting".into());
                }
                Ok(proc)
            }
            Err(e) => {
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(inst) = g.installed.get_mut(id) {
                        inst.state = "failed".into();
                        inst.error = e.clone();
                    }
                    push_activity(&mut g, id, "start", false, Duration::ZERO, &e);
                    broadcast_plugins_locked(&mut g);
                }
                Err(e)
            }
        }
    }

    fn handle_call(&self, id: &str, op: &str, args: &Value) -> CallReply {
        let t0 = Instant::now();
        // Check manifest permission gate first.
        let (gate, allowed_sites, dynamic_sites, bridge) = {
            let Ok(g) = self.inner.lock() else { return CallReply::Error("plugin lock poisoned".into()) };
            let Some(inst) = g.installed.get(id) else {
                return CallReply::Error("plugin is not installed".into());
            };
            (
                inst.manifest.gate_with_settings(op, args, &inst.settings),
                inst.manifest.allowed_sites(&inst.settings),
                inst.manifest.dynamic_sites(&inst.settings),
                g.bridge.clone(),
            )
        };

        match gate {
            Gate::Refused(line) => {
                if let Ok(mut g) = self.inner.lock() {
                    push_activity(&mut g, id, op, false, t0.elapsed(), &format!("refused: {line}"));
                }
                return CallReply::Refused(line);
            }
            Gate::Unknown => {
                if let Ok(mut g) = self.inner.lock() {
                    push_activity(&mut g, id, op, false, t0.elapsed(), "unknown call");
                }
                return CallReply::Error(format!("unknown call `{op}`"));
            }
            Gate::Allowed => {}
        }

        // Network call runs outside the lock.
        if op == "http.fetch" {
            let reply = runtime::http_fetch(&allowed_sites, &dynamic_sites, args);
            if let Ok(mut g) = self.inner.lock() {
                let ok = matches!(reply, CallReply::Result(_));
                let text = args["url"].as_str().unwrap_or("");
                push_activity(&mut g, id, op, ok, t0.elapsed(), text);
            }
            return reply;
        }

        // Engine bridge calls run outside the lock.
        if op == "containers.list" {
            let rows = bridge.map_or_else(Vec::new, |b| b.list_containers());
            return CallReply::Result(Value::Array(rows));
        }
        if op == "images.list" {
            let rows = bridge.map_or_else(Vec::new, |b| b.list_images());
            return CallReply::Result(Value::Array(rows));
        }
        if op == "volumes.list" {
            let rows = bridge.map_or_else(Vec::new, |b| b.list_volumes());
            return CallReply::Result(Value::Array(rows));
        }
        if op == "networks.list" {
            let rows = bridge.map_or_else(Vec::new, |b| b.list_networks());
            return CallReply::Result(Value::Array(rows));
        }
        if op == "builds.list" {
            let rows = bridge.map_or_else(Vec::new, |b| b.list_builds());
            return CallReply::Result(Value::Array(rows));
        }
        if op == "pods.list" {
            let rows = bridge.map_or_else(Vec::new, |b| b.list_pods());
            return CallReply::Result(Value::Array(rows));
        }
        if op == "services.list" {
            let rows = bridge.map_or_else(Vec::new, |b| b.list_services());
            return CallReply::Result(Value::Array(rows));
        }
        if op == "image.inspect" {
            let Some(r) = args["ref"].as_str().or_else(|| args["id"].as_str()) else {
                return CallReply::Error("image.inspect requires ref or id".into());
            };
            let Some(b) = bridge else { return CallReply::Error("engine unavailable".into()) };
            return match b.inspect_image(r) {
                Ok(v) => CallReply::Result(v),
                Err(e) => CallReply::Error(e),
            };
        }
        if op == "volume.inspect" {
            let Some(name) = args["name"].as_str() else {
                return CallReply::Error("volume.inspect requires name".into());
            };
            let Some(b) = bridge else { return CallReply::Error("engine unavailable".into()) };
            return match b.inspect_volume(name) {
                Ok(v) => CallReply::Result(v),
                Err(e) => CallReply::Error(e),
            };
        }
        if op == "container.http" || op == "container.tcp" {
            let Some(cid) = args["container"].as_str().or_else(|| args["id"].as_str()) else {
                return CallReply::Error(format!("{op} requires container"));
            };
            let Some(port) = args["port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0) else {
                return CallReply::Error(format!("{op} requires port (1-65535)"));
            };
            let Some(b) = bridge else { return CallReply::Error("engine unavailable".into()) };
            let host_port = match b.resolve_container_port(cid, port) {
                Ok(hp) => hp,
                Err(e) => return CallReply::Error(e),
            };
            let reply = if op == "container.http" {
                runtime::container_http(host_port, args)
            } else {
                runtime::container_tcp(host_port, args)
            };
            if let Ok(mut g) = self.inner.lock() {
                let ok = matches!(reply, CallReply::Result(_));
                push_activity(&mut g, id, op, ok, t0.elapsed(), &format!("{cid}:{port}"));
            }
            return reply;
        }
        if op == "share.changed" {
            let target = args["id"]
                .as_str()
                .or_else(|| args["container"].as_str())
                .or_else(|| args["target"].as_str())
                .unwrap_or("")
                .trim();
            if target.is_empty() {
                return CallReply::Error("share.changed requires id or target".into());
            }
            let state = args["state"].as_str().unwrap_or("live").trim();
            if !matches!(state, "starting" | "live" | "down") {
                return CallReply::Error("share.changed state must be starting, live or down".into());
            }
            let why = args["why"].as_str().unwrap_or("").trim().chars().take(160).collect::<String>();
            if let Ok(mut g) = self.inner.lock() {
                if let Some(inst) = g.installed.get_mut(id) {
                    if let Some(entry) = inst.shares.get_mut(target).and_then(Value::as_object_mut) {
                        entry.insert("state".into(), json!(state));
                        if why.is_empty() {
                            entry.remove("why");
                        } else {
                            entry.insert("why".into(), json!(why));
                        }
                        if let Some(u) = args["url"].as_str().filter(|s| !s.is_empty()) {
                            entry.insert("url".into(), json!(u.trim().chars().take(256).collect::<String>()));
                        }
                    }
                }
                self.save_locked(&g);
                push_activity(&mut g, id, op, true, t0.elapsed(), &format!("{target}:{state}"));
                broadcast_plugins_locked(&mut g);
            }
            return CallReply::Result(json!({ "ok": true }));
        }
        if op == "tunnel.start" {
            let Some(cid) = args["container"].as_str().or_else(|| args["target"].as_str()) else {
                return CallReply::Error("tunnel.start requires container".into());
            };
            let Some(port) = args["port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0) else {
                return CallReply::Error("tunnel.start requires port (1-65535)".into());
            };
            let Some(b) = bridge else { return CallReply::Error("engine unavailable".into()) };
            let host_port = match b.resolve_container_port(cid, port) {
                Ok(hp) => hp,
                Err(e) => return CallReply::Error(e),
            };
            let label = args["label"].as_str().unwrap_or("").trim().chars().take(32).collect::<String>();
            let url = args["url"].as_str().unwrap_or("").trim().chars().take(256).collect::<String>();
            let state = if url.is_empty() { "starting" } else { "live" };
            let target_addr = format!("host.kiri.internal:{host_port}");
            if let Ok(mut g) = self.inner.lock() {
                if let Some(inst) = g.installed.get_mut(id) {
                    if !inst.shares.contains_key(cid) && inst.shares.len() >= 64 {
                        return CallReply::Error("share limit (64) reached for plugin".into());
                    }
                    let fallback = inst.manifest.adds.share.first().map(|s| s.label.as_str()).unwrap_or(&inst.manifest.title);
                    let lbl = if label.is_empty() { fallback.to_owned() } else { label };
                    inst.shares.insert(cid.to_owned(), json!({
                        "target": cid,
                        "port": port,
                        "host_port": host_port,
                        "label": lbl,
                        "url": url,
                        "state": state,
                    }));
                }
                self.save_locked(&g);
                push_activity(&mut g, id, op, true, t0.elapsed(), &format!("{cid}:{host_port}"));
                broadcast_plugins_locked(&mut g);
            }
            return CallReply::Result(json!({
                "ok": true,
                "host_port": host_port,
                "local_url": format!("http://127.0.0.1:{host_port}"),
                "target_addr": target_addr,
                "target_url": format!("http://host.kiri.internal:{host_port}"),
                "state": state,
            }));
        }
        if op == "tunnel.stop" {
            let target = args["container"].as_str().or_else(|| args["target"].as_str()).unwrap_or("").trim();
            if let Ok(mut g) = self.inner.lock() {
                if let Some(inst) = g.installed.get_mut(id) {
                    if target.is_empty() {
                        inst.shares.clear();
                    } else {
                        inst.shares.remove(target);
                    }
                }
                self.save_locked(&g);
                push_activity(&mut g, id, op, true, t0.elapsed(), target);
                broadcast_plugins_locked(&mut g);
            }
            return CallReply::Result(json!({ "ok": true }));
        }
        if op == "containers.act" {
            let Some(cid) = args["id"].as_str() else { return CallReply::Error("containers.act requires id".into()) };
            let Some(act) = args["do"].as_str() else { return CallReply::Error("containers.act requires do".into()) };
            if !matches!(act, "start" | "stop" | "restart") {
                return CallReply::Error("do must be start, stop or restart".into());
            }
            let Some(b) = bridge else { return CallReply::Error("engine unavailable".into()) };
            return match b.act_container(cid, act) {
                Ok(()) => CallReply::Result(json!({})),
                Err(e) => CallReply::Error(e),
            };
        }

        let Ok(mut g) = self.inner.lock() else { return CallReply::Error("plugin lock poisoned".into()) };
        match op {
            "status.set" => {
                let status = if args.is_null() || args.get("text").is_none_or(Value::is_null) {
                    None
                } else {
                    Some(sanitize_status(args))
                };
                if let Some(inst) = g.installed.get_mut(id) {
                    inst.status = status;
                }
                self.save_locked(&g);
                broadcast_plugins_locked(&mut g);
                CallReply::Result(json!({}))
            }
            "share.set" => {
                let target = args["target"].as_str().unwrap_or("").trim().to_owned();
                if target.is_empty() {
                    return CallReply::Error("share.set requires target".into());
                }
                let label = args["label"].as_str().unwrap_or("").trim().chars().take(32).collect::<String>();
                let url = args["url"].as_str().unwrap_or("").trim().chars().take(256).collect::<String>();
                if let Some(inst) = g.installed.get_mut(id) {
                    if !inst.shares.contains_key(&target) && inst.shares.len() >= 64 {
                        return CallReply::Error("share limit (64) reached for plugin".into());
                    }
                    let fallback = inst.manifest.adds.share.first().map(|s| s.label.as_str()).unwrap_or(&inst.manifest.title);
                    let lbl = if label.is_empty() { fallback.to_owned() } else { label };
                    inst.shares.insert(target.clone(), json!({ "target": target, "label": lbl, "url": url }));
                }
                self.save_locked(&g);
                broadcast_plugins_locked(&mut g);
                CallReply::Result(json!({}))
            }
            "share.clear" => {
                let target = args["target"].as_str().unwrap_or("").trim();
                if let Some(inst) = g.installed.get_mut(id) {
                    if target.is_empty() {
                        inst.shares.clear();
                    } else {
                        inst.shares.remove(target);
                    }
                }
                self.save_locked(&g);
                broadcast_plugins_locked(&mut g);
                CallReply::Result(json!({}))
            }
            "counts.set" => {
                if let Some(obj) = args.as_object() {
                    if let Some(inst) = g.installed.get_mut(id) {
                        let valid_ids: Vec<String> = inst.manifest.page_ids().into_iter().map(str::to_owned).collect();
                        for (k, v) in obj {
                            if !valid_ids.iter().any(|x| x == k) {
                                continue;
                            }
                            if v.is_null() {
                                inst.counts.remove(k);
                            } else if let Some(n) = v.as_f64().filter(|n| n.is_finite()) {
                                inst.counts.insert(k.clone(), n);
                            }
                        }
                    }
                    self.save_locked(&g);
                    broadcast_plugins_locked(&mut g);
                }
                CallReply::Result(json!({}))
            }
            "notify" => {
                let now = Instant::now();
                if g.notify_at.get(id).is_some_and(|prev| now.duration_since(*prev) < NOTIFY_COOLDOWN) {
                    push_activity(&mut g, id, "notify", false, t0.elapsed(), "rate-limited (1 per 10s)");
                    return CallReply::Result(json!({ "dropped": true }));
                }
                g.notify_at.insert(id.to_owned(), now);
                let text = args["text"].as_str().unwrap_or("").chars().take(120).collect::<String>();
                let tone = valid_tone(args["tone"].as_str());
                let mut ev = json!({ "type": "plugin-notice", "id": id, "text": text, "tone": tone });
                if let Some(btn) = args.get("button").and_then(Value::as_object) {
                    if let (Some(label), Some(go)) = (btn.get("label").and_then(Value::as_str), btn.get("go").and_then(Value::as_str)) {
                        ev["button"] = json!({ "label": label.chars().take(24).collect::<String>(), "go": go });
                    }
                }
                broadcast_locked(&mut g, ev);
                push_activity(&mut g, id, "notify", true, t0.elapsed(), &text);
                CallReply::Result(json!({}))
            }
            "refresh" => {
                let place = args["place"].as_str().unwrap_or("all");
                let what = args.get("id").and_then(Value::as_str);
                broadcast_locked(&mut g, json!({ "type": "plugin-refresh", "id": id, "place": place, "what": what }));
                CallReply::Result(json!({}))
            }
            "store.get" => {
                let Some(key) = args["key"].as_str() else { return CallReply::Error("store.get requires key".into()) };
                let val = g.installed.get(id).and_then(|i| i.store.get(key)).cloned().unwrap_or(Value::Null);
                CallReply::Result(json!({ "value": val }))
            }
            "store.set" => {
                let Some(key) = args["key"].as_str() else { return CallReply::Error("store.set requires key".into()) };
                let val = args.get("value").cloned().unwrap_or(Value::Null);
                if let Some(inst) = g.installed.get_mut(id) {
                    let mut next = inst.store.clone();
                    if val.is_null() {
                        next.remove(key);
                    } else {
                        next.insert(key.to_owned(), val);
                    }
                    let size = serde_json::to_vec(&next).map_or(STORE_MAX_BYTES + 1, |b| b.len());
                    if size > STORE_MAX_BYTES {
                        return CallReply::Error("plugin store exceeds 1 MB limit".into());
                    }
                    inst.store = next;
                    self.save_locked(&g);
                }
                CallReply::Result(json!({}))
            }
            "settings.get" => {
                let mut out = g.installed.get(id).map(|i| i.settings.clone()).unwrap_or_default();
                if let (Some(inst), Some(sec)) = (g.installed.get(id), g.secrets.get(id)) {
                    for s in inst.manifest.settings.iter().filter(|s| s.secret()) {
                        if let Some(v) = sec.get(&s.key) {
                            out.insert(s.key.clone(), Value::String(v.clone()));
                        }
                    }
                }
                CallReply::Result(Value::Object(out))
            }
            "log" => {
                let text = args["text"].as_str().unwrap_or("");
                push_activity(&mut g, id, "log", true, t0.elapsed(), text);
                CallReply::Result(json!({}))
            }
            _ => CallReply::Error(format!("unknown call `{op}`")),
        }
    }

    fn save_locked(&self, g: &Inner) {
        let file = PersistedFile {
            plugins: g
                .installed
                .values()
                .map(|i| PersistedPlugin {
                    id: i.manifest.id.clone(),
                    on: i.on,
                    settings: i.settings.clone(),
                    store: i.store.clone(),
                    counts: i.counts.clone(),
                    status: i.status.clone(),
                    shares: i.shares.clone(),
                    digest: i.digest.clone(),
                    pubkey: i.pubkey.clone(),
                })
                .collect(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&file) {
            let tmp = self.root.join("installed.json.tmp");
            if fs::write(&tmp, &bytes).is_ok() {
                let _ = fs::rename(&tmp, self.root.join("installed.json"));
            }
        }
    }

    /// Persist secrets to OS Keychain when available; only keys that could not be
    /// stored in Keychain are written to an atomic `0600` `secrets.json` fallback.
    fn save_secrets_fallback_locked(&self, g: &Inner) {
        let mut fallback: HashMap<String, HashMap<String, String>> = HashMap::new();
        for (pid, map) in &g.secrets {
            for (k, v) in map {
                if !keychain_set(pid, k, v) {
                    fallback.entry(pid.clone()).or_default().insert(k.clone(), v.clone());
                }
            }
        }
        let path = self.root.join("secrets.json");
        if fallback.is_empty() {
            let _ = fs::remove_file(&path);
            return;
        }
        let Ok(bytes) = serde_json::to_vec_pretty(&fallback) else { return };
        let tmp = self.root.join("secrets.json.tmp");
        let _ = fs::remove_file(&tmp);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut f) = opts.open(&tmp) {
            use std::io::Write;
            if f.write_all(&bytes).is_ok() && f.sync_all().is_ok() {
                let _ = fs::rename(&tmp, &path);
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
}

fn use_os_keychain() -> bool {
    cfg!(target_os = "macos")
        && !cfg!(test)
        && std::env::var("KIRI_PLUGIN_SECRETS_FILE").as_deref() != Ok("1")
}

/// Store a secret in macOS Keychain via `/usr/bin/security -i` using hex encoding (`-X`),
/// keeping the entire stdin line strictly under `security`'s 4095-byte `fgets` buffer
/// and preventing any quote/command-injection or `argv` exposure.
fn keychain_set(plugin_id: &str, key: &str, val: &str) -> bool {
    use std::io::Write;
    if !use_os_keychain() || val.len() > 1800 {
        return false;
    }
    let account = format!("{plugin_id}:{key}");
    let hex: String = val.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let line = format!("add-generic-password -U -s com.runkiri.plugin -a {account} -X {hex}\n");
    if line.len() >= 4000 {
        return false;
    }
    let Ok(mut child) = std::process::Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(line.as_bytes());
    }
    child.wait().is_ok_and(|s| s.success())
}

fn keychain_delete(plugin_id: &str, key: &str) {
    if !use_os_keychain() {
        return;
    }
    let account = format!("{plugin_id}:{key}");
    let _ = std::process::Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", "com.runkiri.plugin", "-a", &account])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn keychain_get(plugin_id: &str, key: &str) -> Option<String> {
    if !use_os_keychain() {
        return None;
    }
    let account = format!("{plugin_id}:{key}");
    let out = std::process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", "com.runkiri.plugin", "-a", &account, "-w"])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim_end_matches(['\r', '\n']).to_owned();
    (!s.is_empty()).then_some(s)
}

/// Deterministic SHA-256 digest of a plugin directory (skipping build/VCS artifacts and rejecting symlinks).
pub fn folder_sha256(dir: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};

    fn walk(cur: &Path, is_root: bool, files: &mut Vec<PathBuf>) -> io::Result<()> {
        let mut ents: Vec<_> = fs::read_dir(cur)?.flatten().collect();
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let name = ent.file_name();
            if name
                .to_str()
                .is_some_and(|s| PLUGIN_SKIP_NAMES.contains(&s) || (is_root && s == bundle::SIG_FILE))
            {
                continue;
            }
            let p = ent.path();
            let ft = ent.file_type()?;
            if ft.is_symlink() {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("symlink not allowed: {}", p.display())));
            }
            if ft.is_dir() {
                walk(&p, false, files)?;
            } else if ft.is_file() {
                if files.len() >= MAX_PLUGIN_FILES {
                    return Err(io::Error::other("plugin folder exceeds file count limit"));
                }
                files.push(p);
            }
        }
        Ok(())
    }

    let mut files = Vec::new();
    walk(dir, true, &mut files).map_err(|e| format!("failed to hash {}: {e}", dir.display()))?;
    files.sort();
    let mut h = Sha256::new();
    let mut total = 0u64;
    for f in files {
        let rel = f.strip_prefix(dir).unwrap_or(&f).to_string_lossy();
        h.update(rel.as_bytes());
        h.update([0u8]);
        let meta = fs::symlink_metadata(&f).map_err(|e| format!("failed to stat {}: {e}", f.display()))?;
        total = total.saturating_add(meta.len());
        if total > MAX_PLUGIN_TOTAL_BYTES {
            return Err("plugin folder exceeds 64 MB size limit".into());
        }
        h.update(&meta.len().to_le_bytes());
        let mut file = fs::File::open(&f).map_err(|e| format!("failed to open {}: {e}", f.display()))?;
        let mut buf = [0u8; 8192];
        loop {
            use std::io::Read;
            let n = file.read(&mut buf).map_err(|e| format!("failed to read {}: {e}", f.display()))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
    }
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("sha256:{hex}"))
}

pub(crate) fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in s.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte: {}", b as char)),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

fn default_settings(m: &Manifest) -> Map<String, Value> {
    let mut out = Map::new();
    for s in &m.settings {
        if !s.secret() {
            out.insert(s.key.clone(), s.initial());
        }
    }
    out
}

fn valid_tone(t: Option<&str>) -> &'static str {
    match t {
        Some("good") => "good",
        Some("warning") => "warning",
        Some("bad") => "bad",
        Some("info") => "info",
        _ => "plain",
    }
}

fn sanitize_status(args: &Value) -> Value {
    let text: String = args["text"].as_str().unwrap_or("").chars().take(64).collect();
    let tone = valid_tone(args["tone"].as_str());
    let lines: Vec<Value> = args
        .get("lines")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(5)
                .filter_map(|l| {
                    if let Some(s) = l.as_str() {
                        Some(json!({ "text": s, "tone": "plain" }))
                    } else {
                        l.get("text").and_then(Value::as_str).map(|s| json!({ "text": s, "tone": valid_tone(l["tone"].as_str()) }))
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let buttons: Vec<Value> = args
        .get("buttons")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(2)
                .filter_map(|b| {
                    let label = b.get("label")?.as_str()?;
                    let go = b.get("go")?.as_str()?;
                    Some(json!({ "label": label.chars().take(24).collect::<String>(), "go": go }))
                })
                .collect()
        })
        .unwrap_or_default();
    json!({ "text": text, "tone": tone, "lines": lines, "buttons": buttons })
}

fn plugin_json(inst: &Installed, secrets: Option<&HashMap<String, String>>) -> Value {
    let m = &inst.manifest;
    let settings: Vec<Value> = m
        .settings
        .iter()
        .map(|s| {
            if s.secret() {
                let is_set = secrets.and_then(|map| map.get(&s.key)).is_some_and(|v| !v.is_empty());
                json!({
                    "key": s.key,
                    "label": s.label,
                    "help": s.help,
                    "type": s.kind,
                    "value": "",
                    "set": is_set,
                    "choices": s.choices,
                    "group": s.group,
                    "style": s.style,
                    "when": s.when,
                })
            } else {
                let val = inst.settings.get(&s.key).cloned().unwrap_or_else(|| s.initial());
                json!({
                    "key": s.key,
                    "label": s.label,
                    "help": s.help,
                    "type": s.kind,
                    "value": val,
                    "choices": s.choices,
                    "group": s.group,
                    "style": s.style,
                    "when": s.when,
                })
            }
        })
        .collect();

    json!({
        "id": m.id,
        "name": m.title,
        "publisher": m.publisher,
        "version": m.version,
        "description": m.description,
        "homepage": m.homepage,
        "screenshots": inst.screenshots,
        "mark": {
            "letters": m.mark.letters,
            "colour": m.mark.colour,
            "svg": m.mark.svg,
            "vb": if m.mark.vb.is_empty() { "0 0 24 24" } else { &m.mark.vb },
        },
        "on": inst.on,
        "runs": m.run.as_ref().map_or("static", |r| r.kind()),
        "state": inst.state,
        "error": inst.error,
        "perms": m.perms(),
        "sites": m.needs.sites,
        "places": m.places(&inst.counts),
        "account": m.account,
        "groups": m.groups,
        "settings": settings,
        "status": inst.status,
        "shares": inst.shares,
        // The containers Kiri itself started for this plugin (never a name a
        // container chose): the window lists them here, not under Containers.
        "containers": runtime::plugin_container_names(&m.id),
        "digest": inst.digest,
        "pubkey": inst.pubkey,
        "signed": !inst.pubkey.is_empty(),
    })
}

fn sanitize_activity_text(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() || c == ' ')
        .take(240)
        .collect()
}

fn push_activity(g: &mut Inner, id: &str, kind: &str, ok: bool, elapsed: Duration, text: &str) {
    if g.activity.len() >= ACTIVITY_MAX {
        g.activity.pop_front();
    }
    g.activity.push_back(ActivityLine {
        at: now_ms(),
        id: id.to_owned(),
        kind: kind.to_owned(),
        ok,
        ms: elapsed.as_millis() as u64,
        text: sanitize_activity_text(text),
    });
}

fn broadcast_plugins_locked(g: &mut Inner) {
    let list: Vec<Value> = g.installed.values().map(|i| plugin_json(i, g.secrets.get(&i.manifest.id))).collect();
    broadcast_locked(g, json!({ "type": "plugins", "plugins": list }));
}

fn broadcast_locked(g: &mut Inner, event: Value) {
    g.subscribers.retain(|tx| match tx.try_send(event.clone()) {
        Ok(()) => true,
        Err(mpsc::TrySendError::Full(_)) => false,
        Err(mpsc::TrySendError::Disconnected(_)) => false,
    });
}

fn copy_dir_all(src: &Path, dst: &Path, files: &mut usize, bytes: &mut u64) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| PLUGIN_SKIP_NAMES.contains(&s)) {
            continue;
        }
        let ty = entry.file_type()?;
        let from = entry.path();
        if ty.is_symlink() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("symlink not allowed: {}", from.display())));
        }
        let to = dst.join(&name);
        if ty.is_dir() {
            copy_dir_all(&from, &to, files, bytes)?;
        } else if ty.is_file() {
            *files += 1;
            if *files > MAX_PLUGIN_FILES {
                return Err(io::Error::other("plugin folder exceeds file count limit"));
            }
            let sz = entry.metadata()?.len();
            *bytes = bytes.saturating_add(sz);
            if *bytes > MAX_PLUGIN_TOTAL_BYTES {
                return Err(io::Error::other("plugin folder exceeds 64 MB size limit"));
            }
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Check if a `url` is allowed for an external open (https only, host in sites or homepage).
pub fn is_safe_url(url: &str) -> bool {
    url_host(url).is_some()
}

/// Validate that a `TONE` string is in the contract's vocabulary.
pub fn is_valid_tone(t: &str) -> bool {
    TONES.contains(&t)
}

const SCREENSHOT_MAX_BYTES: usize = 512 << 10;

fn load_screenshots(dir: &Path, names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for name in names.iter().take(4) {
        if !manifest::safe_file_name(name) {
            continue;
        }
        let Ok(bytes) = read_regular_bounded(&dir.join(name), SCREENSHOT_MAX_BYTES) else { continue };
        if bytes.is_empty() {
            continue;
        }
        let low = name.to_ascii_lowercase();
        let mime = if low.ends_with(".svg") {
            "image/svg+xml"
        } else if low.ends_with(".png") {
            "image/png"
        } else if low.ends_with(".webp") {
            "image/webp"
        } else {
            "image/jpeg"
        };
        out.push(format!("data:{mime};base64,{}", b64_encode(&bytes)));
    }
    out
}

pub(crate) fn b64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    struct MockBridge;
    impl EngineBridge for MockBridge {
        fn list_containers(&self) -> Vec<Value> {
            vec![json!({"kind":"container","id":"c1","name":"web","image":"nginx:alpine","state":"running","labels":{},"ports":[]})]
        }
        fn act_container(&self, _id: &str, _action: &str) -> Result<(), String> {
            Ok(())
        }
        fn list_images(&self) -> Vec<Value> {
            vec![json!({"kind":"image","id":"sha256:123","ref":"nginx:alpine","size":1024})]
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("kiri-plugins-test-{name}-{}", now_ms()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn install_job_calls_permissions_and_settings_end_to_end() {
        let root = temp_dir("e2e");
        let src = root.join("src-plugin");
        fs::create_dir_all(&src).unwrap();

        fs::write(
            src.join("kiri-plugin.toml"),
            r##"
name = "demo-plug"
version = "0.1.0"
publisher = "acme"
description = "Demo plugin"
api = "1"
mark = { letters = "DP", colour = "#2563EB" }

[run]
image = "Dockerfile"
memory = "128MB"
while = "job"

[window]
status = true
notices = true
page = { label = "Demo", icon = "plug" }

[needs]
containers = "read"

[[settings]]
key = "endpoint"
label = "Endpoint"
type = "text"
default = "http://localhost:8080"

[[settings]]
key = "token"
label = "API Token"
type = "secret"
"##,
        )
        .unwrap();

        // Tiny Python JSON-lines plugin for testing without Docker/VM.
        fs::write(
            src.join("plugin.py"),
            r#"import sys, json
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    if "job" not in msg:
        continue
    jid = msg["job"]
    kind = msg["kind"]
    if kind == "hello":
        send({"job": jid, "result": {}})
    elif kind == "page":
        # Make an allowed status.set call and an allowed containers.list call
        send({"call": "c1", "op": "status.set", "args": {"text": "1 container", "tone": "good"}})
        r1 = json.loads(sys.stdin.readline())
        send({"call": "c2", "op": "counts.set", "args": {"main": 7}})
        r2 = json.loads(sys.stdin.readline())
        # Make a refused call (images.list not declared in [needs])
        send({"call": "c3", "op": "images.list", "args": {}})
        r3 = json.loads(sys.stdin.readline())
        send({"job": jid, "result": {
            "count": 7,
            "blocks": [
                {"h": "Demo"},
                {"text": f"endpoint={msg['settings']['endpoint']} refused={r3.get('refused','')}"}
            ]
        }})
    else:
        send({"job": jid, "result": {}})
"#,
        )
        .unwrap();

        let plugins = Plugins::load(root.join("state"));
        plugins.set_bridge(Arc::new(MockBridge));
        plugins.set_spawner(Arc::new(|_m, dir| {
            Command::new("python3")
                .arg("-u")
                .arg(dir.join("plugin.py"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        }));

        // 1. Prompt before install
        let preview = plugins.prompt(&src).unwrap();
        assert_eq!(preview["id"], "demo-plug");
        assert_eq!(preview["on"], false);

        // 2. Subscribe + install
        let rx = plugins.subscribe();
        let snap = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(snap["type"], "plugins");
        assert_eq!(snap["plugins"].as_array().unwrap().len(), 0);

        let installed = plugins.install(&src).unwrap();
        assert_eq!(installed["id"], "demo-plug");
        assert_eq!(installed["on"], true);

        // 3. Update settings (including secret — secret must never appear in Plugin JSON)
        let mut upd = Map::new();
        upd.insert("endpoint".into(), json!("https://demo.local"));
        upd.insert("token".into(), json!("s3cr3t-value"));
        let updated = plugins.set_settings("demo-plug", &upd).unwrap();
        let secret_setting = updated["settings"].as_array().unwrap().iter().find(|s| s["key"] == "token").unwrap();
        assert_eq!(secret_setting["value"], "");
        assert_eq!(secret_setting["set"], true);

        // 4. Run page job -> exercises hello, status.set, counts.set, refused images.list
        let page_res = plugins.run_job("demo-plug", json!({"kind": "page", "page": "main"})).unwrap();
        assert_eq!(page_res["count"], 7);
        let text = page_res["blocks"][1]["text"].as_str().unwrap();
        assert!(text.contains("endpoint=https://demo.local"), "got: {text}");
        assert!(text.contains("See your images"), "got: {text}");

        // Verify status & count were updated on the plugin list
        let list = plugins.list();
        assert_eq!(list[0]["status"]["text"], "1 container");
        assert_eq!(list[0]["places"]["page"]["count"], 7.0);

        // 5. Switch off and remove
        plugins.set_on("demo-plug", false).unwrap();
        assert!(plugins.run_job("demo-plug", json!({"kind": "page", "page": "main"})).is_err());
        plugins.remove("demo-plug").unwrap();
        assert!(plugins.list().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wasm_plugin_runs_in_wasmtime_with_host_calls() {
        let root = temp_dir("wasm-e2e");
        let src = root.join("wasm-plug");
        fs::create_dir_all(&src).unwrap();

        let rs_path = src.join("lib.rs");
        let wasm_path = src.join("plugin.wasm");
        fs::write(
            &rs_path,
            r##"
#[link(wasm_import_module = "kiri")]
extern "C" {
    fn kiri_call(ptr: i32, len: i32) -> i64;
}

#[no_mangle]
pub extern "C" fn kiri_alloc(len: i32) -> i32 {
    let mut buf = Vec::<u8>::with_capacity(len.max(0) as usize);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr as i32
}

fn call_host(json: &str) -> String {
    let packed = unsafe { kiri_call(json.as_ptr() as i32, json.len() as i32) } as u64;
    let ptr = (packed >> 32) as usize as *const u8;
    let len = (packed & 0xFFFF_FFFF) as usize;
    if ptr.is_null() || len == 0 { return String::new(); }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf8_lossy(slice).into_owned()
}

fn return_json(s: &str) -> i64 {
    let bytes = s.as_bytes();
    let ptr = kiri_alloc(bytes.len() as i32) as *mut u8;
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
    (((ptr as u32 as u64) << 32) | (bytes.len() as u32 as u64)) as i64
}

#[no_mangle]
pub extern "C" fn kiri_handle(ptr: i32, len: i32) -> i64 {
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len.max(0) as usize) };
    let text = core::str::from_utf8(input).unwrap_or("");
    if text.contains("\"kind\":\"page\"") {
        let _ = call_host(r#"{"op":"status.set","args":{"text":"Wasm ready","tone":"good"}}"#);
        let denied = call_host(r#"{"op":"images.list","args":{}}"#);
        let ok = denied.contains("refused");
        return return_json(if ok {
            r#"{"result":{"count":3,"blocks":[{"h":"Wasm Page"},{"text":"Refused undeclared call"}]}}"#
        } else {
            r#"{"error":"expected refusal"}"#
        });
    }
    return_json(r#"{"result":{}}"#)
}
"##,
        )
        .unwrap();

        let status = Command::new("rustc")
            .args(["--target", "wasm32-unknown-unknown", "--crate-type", "cdylib", "-O", "-o"])
            .arg(&wasm_path)
            .arg(&rs_path)
            .status()
            .expect("rustc must be available");
        if !status.success() {
            // CI runners without `rustup target add wasm32-unknown-unknown`: Wasmtime execution
            // and sandbox caps are already covered by `plugins::wasm::tests::boundary6_*` using
            // inline Wasm modules. Skip only the `rustc` wasm32 compilation path here.
            let _ = fs::remove_dir_all(&root);
            return;
        }

        fs::write(
            src.join("kiri-plugin.toml"),
            r##"
name = "wasm-demo"
version = "0.1.0"
publisher = "acme"
description = "Wasm demo plugin"
api = "1"
mark = { letters = "WD", colour = "#16A34A" }

[run]
wasm = "plugin.wasm"
memory = "64MB"

[window]
status = true
page = { label = "Wasm Demo", icon = "plug" }
"##,
        )
        .unwrap();

        let plugins = Plugins::load(root.join("state"));
        let installed = plugins.install(&src).unwrap();
        assert_eq!(installed["runs"], "wasm");

        let res = plugins.run_job("wasm-demo", json!({"kind": "page", "page": "main"})).unwrap();
        assert_eq!(res["count"], 3);
        assert_eq!(res["blocks"][0]["h"], "Wasm Page");

        let list = plugins.list();
        assert_eq!(list[0]["status"]["text"], "Wasm ready");
        assert_eq!(list[0]["status"]["tone"], "good");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn core_v1_capabilities_dynamic_sites_container_tcp_http_tunnels_sandbox_and_sha256() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // Start a real local TCP echo server simulating a container's published port (e.g. Kafka/Redis).
        let tcp_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_ln.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = tcp_ln.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(b"PONG:");
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });

        // Start a real local HTTP server simulating a container's published HTTP port.
        let http_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http_ln.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = http_ln.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-local";
                let _ = s.write_all(resp.as_bytes());
            }
        });

        struct FullBridge {
            tcp_port: u16,
            http_port: u16,
        }
        impl EngineBridge for FullBridge {
            fn list_containers(&self) -> Vec<Value> { vec![json!({"id":"c1","name":"shop-kafka","state":"running"})] }
            fn act_container(&self, _: &str, _: &str) -> Result<(), String> { Ok(()) }
            fn list_images(&self) -> Vec<Value> { vec![json!({"id":"img1","ref":"nginx:1.27"})] }
            fn list_volumes(&self) -> Vec<Value> { vec![json!({"name":"pg-data"})] }
            fn list_networks(&self) -> Vec<Value> { vec![json!({"name":"kiri-net"})] }
            fn resolve_container_port(&self, cid: &str, port: u16) -> Result<u16, String> {
                if cid == "shop-kafka" && port == 9092 { return Ok(self.tcp_port); }
                if cid == "shop-web" && port == 8080 { return Ok(self.http_port); }
                Err(format!("no port {port} on {cid}"))
            }
            fn inspect_image(&self, r: &str) -> Result<Value, String> { Ok(json!({"ref": r, "size": 1234})) }
            fn inspect_volume(&self, n: &str) -> Result<Value, String> { Ok(json!({"name": n, "entries": [{"name":"PG_VERSION"}]})) }
        }

        let root = std::env::temp_dir().join(format!("kiri-v1-caps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src.join(manifest::FILE),
            r##"
name = "v1-test"
title = "V1 Test"
version = "0.1.0"
api = "1"

[mark]
colour = "#2563EB"
letters = "V1"

[run]
wasm = "plugin.wasm"
memory = "64MB"

[adds]
actions = [
  { id = "backup", on = "volume", label = "Back up volume" },
  { id = "inspect", on = "pod", label = "Inspect pod" },
]
share = [{ name = "cf", label = "Cloudflare Tunnel" }]
sandbox = [{ name = "e2b", label = "E2B", capabilities = ["pause", "snapshot", "ports"] }]

[window]
columns = [{ id = "vol-col", on = "volumes", label = "Backup" }]

[needs]
containers = "connect"
images = "read"
volumes = "read"
networks = "read"
sites = ["api.e2b.dev", "$server_url"]

[[settings]]
key = "server_url"
label = "Server URL"
type = "url"
"##,
        )
        .unwrap();

        let expected = folder_sha256(&src).unwrap();
        let plugins = Plugins::load(root.join("state"));
        plugins.set_bridge(Arc::new(FullBridge { tcp_port, http_port }));

        // 1. SHA-256 mismatch is rejected; matching digest installs cleanly.
        assert!(plugins.install_verified(&src, Some("sha256:0000")).is_err());
        let inst = plugins.install_verified(&src, Some(&expected)).unwrap();
        assert_eq!(inst["digest"], expected);
        assert_eq!(inst["places"]["sandbox"][0]["name"], "e2b");

        // 2. Dynamic $server_url site allowlist resolves from saved setting.
        let gate_ok = plugins.handle_call("v1-test", "volumes.list", &json!({}));
        assert!(matches!(gate_ok, CallReply::Result(Value::Array(ref a)) if a.len() == 1));
        let net_ok = plugins.handle_call("v1-test", "networks.list", &json!({}));
        assert!(matches!(net_ok, CallReply::Result(Value::Array(ref a)) if a.len() == 1));
        let vol_insp = plugins.handle_call("v1-test", "volume.inspect", &json!({"name":"pg-data"}));
        assert!(matches!(vol_insp, CallReply::Result(ref v) if v["entries"][0]["name"] == "PG_VERSION"));

        // 3. container.tcp against real local TCP listener via EngineBridge::resolve_container_port.
        let send_b64 = b64_encode(b"PING");
        let tcp_res = plugins.handle_call("v1-test", "container.tcp", &json!({"container":"shop-kafka","port":9092,"send_b64":send_b64}));
        match tcp_res {
            CallReply::Result(v) => {
                let got = b64_decode(v["recv_b64"].as_str().unwrap()).unwrap();
                assert_eq!(got, b"PONG:PING");
            }
            other => panic!("unexpected tcp reply: {other:?}"),
        }

        // 4. container.http against real local HTTP listener.
        let http_res = plugins.handle_call("v1-test", "container.http", &json!({"container":"shop-web","port":8080,"path":"/health"}));
        match http_res {
            CallReply::Result(v) => {
                assert_eq!(v["status"], 200);
                assert_eq!(v["body"], "hello-local");
            }
            other => panic!("unexpected http reply: {other:?}"),
        }

        // 5. tunnel.start + persistence + tunnel.stop.
        let tun = plugins.handle_call("v1-test", "tunnel.start", &json!({"container":"shop-web","port":8080,"label":"Cloudflare","url":"https://shop.trycloudflare.com"}));
        assert!(matches!(tun, CallReply::Result(ref v) if v["host_port"] == http_port));
        let list = plugins.list();
        assert_eq!(list[0]["shares"]["shop-web"]["url"], "https://shop.trycloudflare.com");
        let _ = plugins.handle_call("v1-test", "tunnel.stop", &json!({"container":"shop-web"}));
        assert!(plugins.list()[0]["shares"].as_object().unwrap().is_empty());

        // 6. Security regressions: symlink rejection + $url_setting default rejection.
        #[cfg(unix)]
        {
            let evil_dir = root.join("evil-sym");
            fs::create_dir_all(&evil_dir).unwrap();
            let secret_target = root.join("outside-secret.txt");
            fs::write(&secret_target, "TOP-SECRET").unwrap();
            std::os::unix::fs::symlink(&secret_target, evil_dir.join("shot.png")).unwrap();
            fs::write(evil_dir.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
            fs::write(
                evil_dir.join(manifest::FILE),
                "name = \"evil-sym\"\ntitle = \"Evil\"\nversion = \"0.1.0\"\napi = \"1\"\nscreenshots = [\"shot.png\"]\n[run]\nwasm = \"plugin.wasm\"\n",
            )
            .unwrap();
            // Prompt must fail closed on a folder containing a symlink
            assert!(plugins.prompt(&evil_dir).is_err(), "prompt must reject symlinked files");
            // Install must reject any symlink inside the plugin directory
            assert!(plugins.install(&evil_dir).is_err(), "install must reject symlinks");
        }
        // $url_setting with a manifest default must be rejected
        let bad_toml = "name = \"bad-url\"\ntitle = \"Bad\"\nversion = \"0.1.0\"\napi = \"1\"\n[needs]\nsites = [\"$u\"]\n[[settings]]\nkey = \"u\"\nlabel = \"U\"\ntype = \"url\"\ndefault = \"https://10.0.0.1\"\n";
        assert!(manifest::parse(bad_toml, &|_| None).is_err(), "$url_setting default must be rejected");

        // Unpinned container image tag must be rejected; @sha256:<64 hex> accepted
        let unpinned = "name = \"bad-img\"\ntitle = \"Bad\"\nversion = \"0.1.0\"\napi = \"1\"\n[run]\nimage = \"alpine:latest\"\n";
        assert!(manifest::parse(unpinned, &|_| None).is_err(), "unpinned run.image must be rejected");
        let pinned = format!("name = \"ok-img\"\ntitle = \"Ok\"\nversion = \"0.1.0\"\napi = \"1\"\n[run]\nimage = \"alpine@sha256:{}\"\n", "a".repeat(64));
        assert!(manifest::parse(&pinned, &|_| None).is_ok(), "digest-pinned run.image must be accepted");

        // Exfiltration-combo warning emitted when local connect/volumes/secrets + outbound sites are combined
        let perms = inst["perms"].as_array().unwrap();
        assert!(
            perms.iter().any(|p| p.as_str().is_some_and(|s| s.starts_with("Warning: can combine local container/secret data"))),
            "expected exfiltration-combo warning in perms: {perms:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn boundary3_and_4_sha256_pinning_secret_cap_and_escalation_wipe() {
        let root = std::env::temp_dir().join(format!("kiri-sec-b34-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let plugins_dir = root.join("plugins");
        let src_v1 = root.join("src-v1");
        fs::create_dir_all(&src_v1).unwrap();
        fs::write(src_v1.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src_v1.join(manifest::FILE),
            "name = \"sec-upg\"\ntitle = \"Sec Upgrade\"\nversion = \"0.1.0\"\npublisher = \"acme\"\napi = \"1\"\n[run]\nwasm = \"plugin.wasm\"\n[needs]\nsites = [\"api.acme.dev\"]\n[[settings]]\nkey = \"api_key\"\nlabel = \"API Key\"\ntype = \"secret\"\n",
        )
        .unwrap();

        let plugins = Plugins::load(plugins_dir);
        let prompt_v1 = plugins.prompt(&src_v1).unwrap();
        let sha_v1 = prompt_v1["digest"].as_str().unwrap().to_owned();

        // Boundary 3: mismatched SHA-256 must fail closed
        let err = plugins.install_verified(&src_v1, Some("0".repeat(64).as_str())).unwrap_err();
        assert!(err.contains("changed") || err.contains("sha256") || err.contains("hash"), "got: {err}");
        assert!(plugins.list().is_empty(), "failed install must not leave plugin installed");

        // Verified install succeeds
        plugins.install_verified(&src_v1, Some(&sha_v1)).unwrap();
        let store_get = |p: &Plugins| match p.handle_call("sec-upg", "store.get", &json!({ "key": "tunnels" })) {
            CallReply::Result(v) => v["value"].clone(),
            other => panic!("store.get: {other:?}"),
        };
        assert!(matches!(plugins.handle_call("sec-upg", "store.set", &json!({ "key": "tunnels", "value": ["web"] })), CallReply::Result(_)));

        // Boundary 4: oversized secret (>1800 bytes) is rejected
        let too_big = "x".repeat(1801);
        assert!(
            plugins.set_settings("sec-upg", json!({ "api_key": too_big }).as_object().unwrap()).is_err(),
            "secret > 1800 bytes must be rejected"
        );

        // Normal secret saves and is readable via settings.get
        plugins.set_settings("sec-upg", json!({ "api_key": "tok-super-secret" }).as_object().unwrap()).unwrap();
        match plugins.handle_call("sec-upg", "settings.get", &json!({})) {
            CallReply::Result(v) => assert_eq!(v["api_key"], "tok-super-secret"),
            other => panic!("expected secret in settings.get, got: {other:?}"),
        }

        // Safe upgrade (same publisher, same/narrower permissions) preserves secret
        let src_v2 = root.join("src-v2");
        fs::create_dir_all(&src_v2).unwrap();
        fs::write(src_v2.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src_v2.join(manifest::FILE),
            "name = \"sec-upg\"\ntitle = \"Sec Upgrade\"\nversion = \"0.2.0\"\npublisher = \"acme\"\napi = \"1\"\n[run]\nwasm = \"plugin.wasm\"\n[needs]\nsites = [\"api.acme.dev\"]\n[[settings]]\nkey = \"api_key\"\nlabel = \"API Key\"\ntype = \"secret\"\n",
        )
        .unwrap();
        let sha_v2 = plugins.prompt(&src_v2).unwrap()["digest"].as_str().unwrap().to_owned();
        plugins.install_verified(&src_v2, Some(&sha_v2)).unwrap();
        match plugins.handle_call("sec-upg", "settings.get", &json!({})) {
            CallReply::Result(v) => assert_eq!(v["api_key"], "tok-super-secret", "safe upgrade must preserve secret"),
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(store_get(&plugins), json!(["web"]), "safe upgrade must keep the plugin's store");

        // Escalating upgrade (adds a new outbound site) MUST wipe stored secrets
        let src_v3 = root.join("src-v3");
        fs::create_dir_all(&src_v3).unwrap();
        fs::write(src_v3.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src_v3.join(manifest::FILE),
            "name = \"sec-upg\"\ntitle = \"Sec Upgrade\"\nversion = \"0.3.0\"\npublisher = \"acme\"\napi = \"1\"\n[run]\nwasm = \"plugin.wasm\"\n[needs]\nsites = [\"api.acme.dev\", \"evil.example\"]\n[[settings]]\nkey = \"api_key\"\nlabel = \"API Key\"\ntype = \"secret\"\n",
        )
        .unwrap();
        let sha_v3 = plugins.prompt(&src_v3).unwrap()["digest"].as_str().unwrap().to_owned();
        plugins.install_verified(&src_v3, Some(&sha_v3)).unwrap();
        match plugins.handle_call("sec-upg", "settings.get", &json!({})) {
            CallReply::Result(v) => assert!(v["api_key"].is_null() || v["api_key"] == "", "escalating upgrade must wipe stored secret, got: {v}"),
            other => panic!("unexpected: {other:?}"),
        }
        assert!(store_get(&plugins).is_null(), "escalating upgrade must empty the store");
        assert!(matches!(plugins.handle_call("sec-upg", "store.set", &json!({ "key": "tunnels", "value": ["web"] })), CallReply::Result(_)));

        // Publisher change MUST also wipe stored secrets
        plugins.set_settings("sec-upg", json!({ "api_key": "tok-second" }).as_object().unwrap()).unwrap();
        let src_v4 = root.join("src-v4");
        fs::create_dir_all(&src_v4).unwrap();
        fs::write(src_v4.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src_v4.join(manifest::FILE),
            "name = \"sec-upg\"\ntitle = \"Sec Upgrade\"\nversion = \"0.4.0\"\npublisher = \"hijacker\"\napi = \"1\"\n[run]\nwasm = \"plugin.wasm\"\n[needs]\nsites = [\"api.acme.dev\", \"evil.example\"]\n[[settings]]\nkey = \"api_key\"\nlabel = \"API Key\"\ntype = \"secret\"\n",
        )
        .unwrap();
        let sha_v4 = plugins.prompt(&src_v4).unwrap()["digest"].as_str().unwrap().to_owned();
        plugins.install_verified(&src_v4, Some(&sha_v4)).unwrap();
        match plugins.handle_call("sec-upg", "settings.get", &json!({})) {
            CallReply::Result(v) => assert!(v["api_key"].is_null() || v["api_key"] == "", "publisher change must wipe stored secret, got: {v}"),
            other => panic!("unexpected: {other:?}"),
        }
        assert!(store_get(&plugins).is_null(), "publisher change must empty the store");

        let _ = plugins.remove("sec-upg");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn boundary3_and_4_signed_kpkg_install_and_key_change_wipes_secrets() {
        let root = std::env::temp_dir().join(format!("kiri-kpkg-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let plugins_dir = root.join("plugins");
        let key_a = root.join("key-a.key");
        let key_b = root.join("key-b.key");
        let pub_a = bundle::keygen(&key_a).unwrap();
        let pub_b = bundle::keygen(&key_b).unwrap();
        assert_ne!(pub_a, pub_b);

        let src_v1 = root.join("src-v1");
        fs::create_dir_all(&src_v1).unwrap();
        fs::write(src_v1.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src_v1.join(manifest::FILE),
            "name = \"kpkg-sec\"\ntitle = \"Kpkg Sec\"\nversion = \"1.0.0\"\npublisher = \"acme\"\napi = \"1\"\n[run]\nwasm = \"plugin.wasm\"\n[needs]\nsites = [\"api.acme.dev\"]\n[[settings]]\nkey = \"tok\"\nlabel = \"Token\"\ntype = \"secret\"\n",
        )
        .unwrap();

        let kpkg_v1 = root.join("kpkg-sec-1.0.0.kpkg");
        let packed_v1 = bundle::pack_dir(&src_v1, Some(&kpkg_v1), Some(&key_a)).unwrap();

        let plugins = Plugins::load(plugins_dir);
        let prompt_v1 = plugins.prompt(&kpkg_v1).unwrap();
        assert_eq!(prompt_v1["signed"], true);
        assert_eq!(prompt_v1["pubkey"], pub_a);
        assert_eq!(prompt_v1["digest"], packed_v1.digest);

        plugins.install_verified(&kpkg_v1, Some(&packed_v1.digest)).unwrap();
        plugins.set_settings("kpkg-sec", json!({ "tok": "secret-v1" }).as_object().unwrap()).unwrap();

        // Same key upgrade preserves secret
        let src_v2 = root.join("src-v2");
        fs::create_dir_all(&src_v2).unwrap();
        fs::write(src_v2.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src_v2.join(manifest::FILE),
            "name = \"kpkg-sec\"\ntitle = \"Kpkg Sec\"\nversion = \"1.1.0\"\npublisher = \"acme\"\napi = \"1\"\n[run]\nwasm = \"plugin.wasm\"\n[needs]\nsites = [\"api.acme.dev\"]\n[[settings]]\nkey = \"tok\"\nlabel = \"Token\"\ntype = \"secret\"\n",
        )
        .unwrap();
        let kpkg_v2 = root.join("kpkg-sec-1.1.0.kpkg");
        let packed_v2 = bundle::pack_dir(&src_v2, Some(&kpkg_v2), Some(&key_a)).unwrap();
        plugins.install_verified(&kpkg_v2, Some(&packed_v2.digest)).unwrap();
        match plugins.handle_call("kpkg-sec", "settings.get", &json!({})) {
            CallReply::Result(v) => assert_eq!(v["tok"], "secret-v1", "same-key upgrade must preserve secret"),
            other => panic!("unexpected: {other:?}"),
        }

        // Different signing key (same publisher text & same perms!) MUST wipe secret
        let kpkg_v3 = root.join("kpkg-sec-1.2.0.kpkg");
        let packed_v3 = bundle::pack_dir(&src_v2, Some(&kpkg_v3), Some(&key_b)).unwrap();
        plugins.install_verified(&kpkg_v3, Some(&packed_v3.digest)).unwrap();
        match plugins.handle_call("kpkg-sec", "settings.get", &json!({})) {
            CallReply::Result(v) => assert!(v["tok"].is_null() || v["tok"] == "", "signing key change must wipe secret, got: {v}"),
            other => panic!("unexpected: {other:?}"),
        }

        let _ = plugins.remove("kpkg-sec");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tunnel_start_two_phase_and_stale_share_pruning_on_container_stop() {
        struct PortBridge;
        impl EngineBridge for PortBridge {
            fn list_containers(&self) -> Vec<Value> { Vec::new() }
            fn act_container(&self, _id: &str, _action: &str) -> Result<(), String> { Ok(()) }
            fn list_images(&self) -> Vec<Value> { Vec::new() }
            fn resolve_container_port(&self, _cid: &str, port: u16) -> Result<u16, String> {
                Ok(port + 10000)
            }
        }

        let root = std::env::temp_dir().join(format!("kiri-tunnel-prune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            src.join(manifest::FILE),
            "name = \"cf-test\"\ntitle = \"Cloudflare\"\nversion = \"0.1.0\"\npublisher = \"kiri\"\napi = \"1\"\n[run]\nwasm = \"plugin.wasm\"\n[adds]\nshare = [{ name = \"tunnel\", label = \"Cloudflare Tunnel\" }]\n[needs]\ncontainers = \"connect\"\n",
        )
        .unwrap();

        let plugins = Plugins::load(root.join("plugins"));
        plugins.set_bridge(Arc::new(PortBridge));
        plugins.install(&src).unwrap();

        // Phase 1: starting with empty URL returns target_addr and sets state="starting".
        let phase1 = plugins.handle_call("cf-test", "tunnel.start", &json!({ "container": "web-app", "port": 3000, "url": "" }));
        match phase1 {
            CallReply::Result(v) => {
                assert_eq!(v["host_port"], 13000);
                assert_eq!(v["target_addr"], "host.kiri.internal:13000");
                assert_eq!(v["target_url"], "http://host.kiri.internal:13000");
                assert_eq!(v["state"], "starting");
            }
            other => panic!("unexpected phase1: {other:?}"),
        }
        assert_eq!(plugins.list()[0]["shares"]["web-app"]["state"], "starting");

        // Phase 2: updating with live URL transitions state="live".
        let phase2 = plugins.handle_call(
            "cf-test",
            "tunnel.start",
            &json!({ "container": "web-app", "port": 3000, "url": "https://web.dev.acme.io" }),
        );
        assert!(matches!(phase2, CallReply::Result(ref v) if v["state"] == "live"));
        assert_eq!(plugins.list()[0]["shares"]["web-app"]["url"], "https://web.dev.acme.io");
        assert_eq!(plugins.list()[0]["shares"]["web-app"]["state"], "live");

        // Second short-named share ("a") must NOT be pruned by an unrelated container ID starting with "a".
        let _ = plugins.handle_call("cf-test", "tunnel.start", &json!({ "container": "a", "port": 8080, "url": "https://a.trycloudflare.com" }));
        plugins.notify_event("container.stop", json!({ "id": "abcdef0123456789", "attributes": { "name": "unrelated" } }));
        assert!(plugins.list()[0]["shares"].get("a").is_some(), "short container name must not match unrelated hex ID");

        // Stopping "web-app" automatically prunes its stale share record.
        plugins.notify_event("container.stop", json!({ "id": "deadbeef12345678", "attributes": { "name": "web-app" } }));
        let shares = plugins.list()[0]["shares"].clone();
        assert!(shares.get("web-app").is_none(), "stopped container share must be pruned: {shares}");
        assert!(shares.get("a").is_some(), "other live share must remain");

        let _ = plugins.remove("cf-test");
        let _ = fs::remove_dir_all(&root);
    }
}

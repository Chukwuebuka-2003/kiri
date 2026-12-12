//! Container Device Interface (CDI) spec loader and resolver for Kubernetes
//! CRI (`cdi_devices` and `cdi.k8s.io/*` annotations), supporting GPUs and
//! Dynamic Resource Allocation (DRA) without host runtime hooks.
//!
//! Follows the CNCF CDI specification (`tags.cncf.io/container-device-interface`):
//! - Scans `/etc/cdi` then `/var/run/cdi` (or `KIRI_CDI_SPEC_DIRS`), sorted
//!   lexicographically per directory; later specs override earlier ones for
//!   the same `<vendor>/<class>` kind.
//! - Validates qualified device names (`<vendor>/<class>=<name>`), clean paths,
//!   device permissions, and non-overflowing additional GIDs.
//! - Refuses CDI `hooks` explicitly, preserving Kiri's no-host-hooks boundary.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

/// Default CDI specification directories in ascending precedence order.
pub const DEFAULT_SPEC_DIRS: [&str; 2] = ["/etc/cdi", "/var/run/cdi"];

/// Maximum size of a single CDI specification file (4 MiB).
const MAX_SPEC_BYTES: u64 = 4 << 20;

/// Maximum number of CDI devices injected into a single container.
const MAX_CDI_DEVICES: usize = 256;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecFile {
    #[serde(default)]
    cdi_version: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    devices: Vec<SpecDevice>,
    #[serde(default)]
    container_edits: ContainerEdits,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecDevice {
    #[serde(default)]
    name: String,
    #[serde(default)]
    container_edits: ContainerEdits,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerEdits {
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    device_nodes: Vec<SpecDeviceNode>,
    #[serde(default)]
    mounts: Vec<SpecMount>,
    #[serde(default)]
    hooks: Vec<serde_json::Value>,
    #[serde(default)]
    additional_gids: Vec<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecDeviceNode {
    #[serde(default)]
    path: String,
    #[serde(default)]
    host_path: String,
    #[serde(default)]
    permissions: String,
    #[serde(default, rename = "type")]
    kind: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecMount {
    #[serde(default)]
    host_path: String,
    #[serde(default)]
    container_path: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    options: Vec<String>,
}

/// Validated device node resolved from CDI specs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDevice {
    pub host_path: String,
    pub container_path: String,
    pub permissions: String,
}

/// Validated mount resolved from CDI specs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMount {
    pub host_path: String,
    pub container_path: String,
    pub kind: String,
    pub options: Vec<String>,
}

/// Combined validated container edits from all requested CDI devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedEdits {
    pub env: Vec<String>,
    pub devices: Vec<ResolvedDevice>,
    pub mounts: Vec<ResolvedMount>,
    pub additional_gids: Vec<i64>,
}

/// Configured CDI spec directories (`KIRI_CDI_SPEC_DIRS` colon-separated, or
/// [`DEFAULT_SPEC_DIRS`]).
pub fn spec_dirs() -> Vec<PathBuf> {
    if let Ok(raw) = std::env::var("KIRI_CDI_SPEC_DIRS") {
        let dirs: Vec<PathBuf> = raw.split(':').filter(|s| !s.is_empty()).map(PathBuf::from).collect();
        if !dirs.is_empty() {
            return dirs;
        }
    }
    DEFAULT_SPEC_DIRS.iter().map(PathBuf::from).collect()
}

/// Collects qualified CDI device names from CRI `cdi_devices` and `cdi.k8s.io/*`
/// annotations, deduplicating while preserving order.
pub fn collect_requested(
    cri_devices: &[String],
    annotations: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    };
    for name in cri_devices {
        push(name);
    }
    let mut keys: Vec<&String> = annotations.keys().filter(|k| k.starts_with("cdi.k8s.io/")).collect();
    keys.sort();
    for k in keys {
        if let Some(val) = annotations.get(k) {
            for part in val.split(',') {
                push(part);
            }
        }
    }
    out
}

/// Parses and validates a qualified CDI device name `<vendor>/<class>=<name>`.
pub fn parse_qualified_name(raw: &str) -> Result<(&str, &str), String> {
    let Some((kind, dev_name)) = raw.split_once('=') else {
        return Err(format!("invalid CDI device {raw:?}: expected <vendor>/<class>=<name>"));
    };
    validate_kind(kind)?;
    validate_device_name(dev_name)?;
    Ok((kind, dev_name))
}

fn validate_vendor_or_class(s: &str, what: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 128 {
        return Err(format!("invalid CDI {what} {s:?}"));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(format!("invalid CDI {what} {s:?}"));
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
        return Err(format!("invalid CDI {what} {s:?}"));
    }
    Ok(())
}

fn validate_kind(kind: &str) -> Result<(), String> {
    let Some((vendor, class)) = kind.split_once('/') else {
        return Err(format!("invalid CDI kind {kind:?}: expected <vendor>/<class>"));
    };
    if class.contains('/') {
        return Err(format!("invalid CDI kind {kind:?}: unexpected extra '/'"));
    }
    validate_vendor_or_class(vendor, "vendor")?;
    validate_vendor_or_class(class, "class")
}

fn validate_device_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!("invalid CDI device name {name:?}"));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!("invalid CDI device name {name:?}"));
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')) {
        return Err(format!("invalid CDI device name {name:?}"));
    }
    Ok(())
}

fn clean_abs_path(p: &str) -> bool {
    !p.is_empty()
        && p.starts_with('/')
        && !p.contains(['\t', '\n', '\r', '\0'])
        && !Path::new(p).components().any(|c| matches!(c, Component::ParentDir))
}

fn clean_under(p: &str, prefix: &str) -> bool {
    clean_abs_path(p) && p.starts_with(prefix) && p != prefix
}

fn check_perms(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Ok("rwm".to_owned());
    }
    let (mut r, mut w, mut m) = (false, false, false);
    for ch in raw.chars() {
        match ch {
            'r' if !r => r = true,
            'w' if !w => w = true,
            'm' if !m => m = true,
            _ => return Err(format!("invalid CDI device permissions {raw:?}")),
        }
    }
    Ok(raw.to_owned())
}

/// Resolves all `requested` CDI qualified device names using [`spec_dirs()`].
pub fn resolve(requested: &[String]) -> Result<ResolvedEdits, String> {
    if requested.is_empty() {
        return Ok(ResolvedEdits::default());
    }
    resolve_in(requested, &spec_dirs())
}

/// Resolves `requested` CDI qualified device names against `dirs` (in ascending
/// precedence order).
pub fn resolve_in(requested: &[String], dirs: &[PathBuf]) -> Result<ResolvedEdits, String> {
    if requested.is_empty() {
        return Ok(ResolvedEdits::default());
    }
    if requested.len() > MAX_CDI_DEVICES {
        return Err(format!("too many CDI devices requested ({} > {MAX_CDI_DEVICES})", requested.len()));
    }
    let mut parsed_req = Vec::with_capacity(requested.len());
    for raw in requested {
        parsed_req.push(parse_qualified_name(raw)?);
    }

    // Load all valid `.json` CDI spec files across `dirs`; later entries win for
    // the same `kind`, matching the CNCF CDI registry semantics.
    let mut registry: BTreeMap<String, SpecFile> = BTreeMap::new();
    for dir in dirs {
        let Ok(rd) = fs::read_dir(dir) else { continue };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(md) = fs::metadata(dir)
                && md.mode() & 0o002 != 0
            {
                return Err(format!("CDI spec directory {} is world-writable", dir.display()));
            }
        }
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json")))
            .collect();
        files.sort();
        for path in files {
            let md = fs::metadata(&path).map_err(|e| format!("CDI spec {}: {e}", path.display()))?;
            if !md.is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if md.mode() & 0o002 != 0 {
                    return Err(format!("CDI spec {} is world-writable", path.display()));
                }
            }
            if md.len() > MAX_SPEC_BYTES {
                return Err(format!("CDI spec {} exceeds {} bytes", path.display(), MAX_SPEC_BYTES));
            }
            let bytes = fs::read(&path).map_err(|e| format!("read CDI spec {}: {e}", path.display()))?;
            let spec: SpecFile = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse CDI spec {}: {e}", path.display()))?;
            if !spec.cdi_version.starts_with("0.") {
                return Err(format!("CDI spec {}: unsupported cdiVersion {:?}", path.display(), spec.cdi_version));
            }
            validate_kind(&spec.kind).map_err(|e| format!("CDI spec {}: {e}", path.display()))?;
            registry.insert(spec.kind.clone(), spec);
        }
    }

    let mut out = ResolvedEdits::default();
    let mut applied_spec_kinds = HashSet::new();
    for (kind, dev_name) in parsed_req {
        let spec = registry
            .get(kind)
            .ok_or_else(|| format!("CDI device {kind}={dev_name}: no spec found for kind {kind:?}"))?;
        let dev = spec
            .devices
            .iter()
            .find(|d| d.name == dev_name)
            .ok_or_else(|| format!("CDI device {kind}={dev_name}: device {dev_name:?} not found in spec"))?;
        if applied_spec_kinds.insert(kind.to_owned()) {
            apply_edits(&spec.container_edits, kind, &mut out)?;
        }
        apply_edits(&dev.container_edits, &format!("{kind}={dev_name}"), &mut out)?;
    }
    Ok(out)
}

fn apply_edits(edits: &ContainerEdits, label: &str, out: &mut ResolvedEdits) -> Result<(), String> {
    if !edits.hooks.is_empty() {
        return Err(format!(
            "CDI {label}: hooks are not supported by Kiri (Kiri does not execute host runtime hooks)"
        ));
    }
    for e in &edits.env {
        let Some((k, _)) = e.split_once('=') else {
            return Err(format!("CDI {label}: invalid env entry {e:?}: expected KEY=VALUE"));
        };
        if k.is_empty() || e.contains(['\0', '\n', '\r']) {
            return Err(format!("CDI {label}: invalid env entry {e:?}"));
        }
        out.env.push(e.clone());
    }
    for d in &edits.device_nodes {
        let container_path = d.path.as_str();
        let host_path = if d.host_path.is_empty() { container_path } else { d.host_path.as_str() };
        if !clean_under(container_path, "/dev/") {
            return Err(format!("CDI {label}: device path {container_path:?} must be a clean path under /dev"));
        }
        if !clean_under(host_path, "/dev/") && !clean_under(host_path, "/var/lib/kubelet/") {
            return Err(format!(
                "CDI {label}: device hostPath {host_path:?} must be a clean path under /dev or /var/lib/kubelet"
            ));
        }
        if !d.kind.is_empty() && !matches!(d.kind.as_str(), "c" | "b" | "u" | "p") {
            return Err(format!("CDI {label}: unsupported device type {:?}", d.kind));
        }
        let permissions = check_perms(&d.permissions)?;
        let entry = ResolvedDevice {
            host_path: host_path.to_owned(),
            container_path: container_path.to_owned(),
            permissions,
        };
        if !out.devices.contains(&entry) {
            out.devices.push(entry);
        }
    }
    for m in &edits.mounts {
        if !clean_abs_path(&m.container_path) || m.container_path == "/" {
            return Err(format!("CDI {label}: invalid mount containerPath {:?}", m.container_path));
        }
        let kind = match m.kind.as_str() {
            "" | "bind" | "none" => "bind",
            "tmpfs" => "tmpfs",
            other => return Err(format!("CDI {label}: unsupported mount type {other:?}")),
        };
        if kind == "bind" && !clean_abs_path(&m.host_path) {
            return Err(format!("CDI {label}: invalid mount hostPath {:?}", m.host_path));
        }
        for opt in &m.options {
            if opt.contains(['\t', '\n', '\r', '\0']) {
                return Err(format!("CDI {label}: invalid mount option {opt:?}"));
            }
        }
        let entry = ResolvedMount {
            host_path: m.host_path.clone(),
            container_path: m.container_path.clone(),
            kind: kind.to_owned(),
            options: m.options.clone(),
        };
        if !out.mounts.contains(&entry) {
            out.mounts.push(entry);
        }
    }
    for &gid in &edits.additional_gids {
        if gid == u32::MAX {
            return Err(format!("CDI {label}: additionalGid {gid} is out of range"));
        }
        let g = i64::from(gid);
        if !out.additional_gids.contains(&g) {
            out.additional_gids.push(g);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kiri-cdi-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validates_qualified_names_and_collects_annotations() {
        assert_eq!(parse_qualified_name("nvidia.com/gpu=all").unwrap(), ("nvidia.com/gpu", "all"));
        assert_eq!(parse_qualified_name("vendor.io/fpga=dev:0").unwrap(), ("vendor.io/fpga", "dev:0"));
        for bad in ["", "nvidia.com/gpu", "nvidia.com/gpu=", "/gpu=0", "1bad.com/gpu=0", "a/b/c=0", "nvidia.com/gpu=-bad"] {
            assert!(parse_qualified_name(bad).is_err(), "{bad:?} must fail");
        }
        let anns = HashMap::from([
            ("cdi.k8s.io/gpu".into(), "nvidia.com/gpu=0, nvidia.com/gpu=1".into()),
            ("other.io/x".into(), "ignored".into()),
        ]);
        let req = collect_requested(&["nvidia.com/gpu=0".into()], &anns);
        assert_eq!(req, vec!["nvidia.com/gpu=0", "nvidia.com/gpu=1"]);
    }

    #[test]
    fn resolves_spec_precedence_and_merges_edits() {
        let base = tempdir("merge");
        let etc_dir = base.join("etc");
        let run_dir = base.join("run");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        fs::write(
            etc_dir.join("nvidia.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "nvidia.com/gpu",
              "containerEdits": {
                "env": ["NVIDIA_VISIBLE_DEVICES=old"]
              },
              "devices": [{ "name": "0", "containerEdits": {} }]
            }"#,
        )
        .unwrap();
        // Higher-precedence /var/run/cdi overrides /etc/cdi for same kind.
        fs::write(
            run_dir.join("nvidia.json"),
            r#"{
              "cdiVersion": "0.7.0",
              "kind": "nvidia.com/gpu",
              "containerEdits": {
                "env": ["NVIDIA_DRIVER_CAPABILITIES=compute,utility"],
                "deviceNodes": [{"path": "/dev/nvidiactl", "permissions": "rw"}],
                "mounts": [{"hostPath": "/usr/lib/libcuda.so.1", "containerPath": "/usr/lib/libcuda.so.1", "options": ["ro", "nosuid", "nodev", "bind"]}],
                "additionalGids": [44]
              },
              "devices": [
                {
                  "name": "0",
                  "containerEdits": {
                    "env": ["GPU_ID=0"],
                    "deviceNodes": [{"path": "/dev/nvidia0", "hostPath": "/dev/nvidia0", "permissions": "rw"}]
                  }
                }
              ]
            }"#,
        )
        .unwrap();

        let edits = resolve_in(&["nvidia.com/gpu=0".into()], &[etc_dir, run_dir]).unwrap();
        assert_eq!(edits.env, vec!["NVIDIA_DRIVER_CAPABILITIES=compute,utility", "GPU_ID=0"]);
        assert_eq!(edits.devices.len(), 2);
        assert_eq!(edits.devices[0].container_path, "/dev/nvidiactl");
        assert_eq!(edits.devices[1].container_path, "/dev/nvidia0");
        assert_eq!(edits.mounts.len(), 1);
        assert_eq!(edits.mounts[0].container_path, "/usr/lib/libcuda.so.1");
        assert_eq!(edits.additional_gids, vec![44]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_hooks_missing_devices_and_path_escapes() {
        let base = tempdir("refuse");
        fs::write(
            base.join("hook.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "vendor.com/hooked",
              "devices": [{
                "name": "0",
                "containerEdits": {
                  "hooks": [{"hookName": "createContainer", "path": "/usr/bin/nvidia-cdi-hook"}]
                }
              }]
            }"#,
        )
        .unwrap();
        let err = resolve_in(&["vendor.com/hooked=0".into()], std::slice::from_ref(&base)).unwrap_err();
        assert!(err.contains("hooks"), "{err}");

        fs::write(
            base.join("badpath.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "vendor.com/bad",
              "devices": [{
                "name": "0",
                "containerEdits": {
                  "deviceNodes": [{"path": "/dev/x", "hostPath": "/etc/shadow"}]
                }
              }]
            }"#,
        )
        .unwrap();
        assert!(resolve_in(&["vendor.com/bad=0".into()], std::slice::from_ref(&base)).is_err());
        assert!(resolve_in(&["vendor.com/missing=0".into()], std::slice::from_ref(&base)).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}

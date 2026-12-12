//! OCI runtime specs (runtime-spec v1.x, as containerd clients write them)
//! lowered to the engine's [`Spec`], the same one a Docker request makes
//! (DESIGN.md 3.4, 9.3; notes/oci-specs.md).
//!
//! The rule is Docker parity: what `docker run` can ask for is accepted and
//! confined the same way; what it cannot is refused, with a reason. Notably:
//! hooks (they run programs on the runtime host), user namespaces and
//! uid/gid mappings, host pid/ipc/uts/mount namespaces and namespace paths,
//! ambient capabilities, custom LSM labels, real-time scheduling, and the
//! Windows, Solaris, VM and z/OS sections. A spec without seccomp still gets
//! Kiri's filter: only an allow-all profile, or privileged, turns it off,
//! as `--security-opt seccomp=unconfined` and `--privileged` do.
//!
//! Every key is looked at: one this module does not know is refused rather
//! than silently ignored, so a newer runtime-spec field cannot weaken a
//! container by being skipped.

use serde_json::{json, Map, Value};

use super::engine::{Limits, Owner, Spec};

/// Why a spec cannot run on Kiri.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn no<T>(why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal(why.into()))
}

/// Mounts Kiri makes itself, hardened, at these targets (by type).
const STANDARD: [(&str, &[&str]); 8] = [
    ("/proc", &["proc"]),
    ("/dev", &["tmpfs"]),
    ("/dev/pts", &["devpts"]),
    ("/dev/shm", &["tmpfs", "shm", "bind"]),
    ("/dev/mqueue", &["mqueue"]),
    ("/sys", &["sysfs"]),
    ("/sys/fs/cgroup", &["cgroup", "cgroup2"]),
    ("/run/containerd/io.containerd.runtime.v2.task", &[]),
];

/// The device cgroup rules every container gets anyway (runc's and
/// Docker's defaults): null, zero, full, random, urandom, tty, console,
/// ptmx, the pts, tun. Allowing them again changes nothing.
const DEFAULT_DEVICES: [(&str, i64, Option<i64>); 10] =
    [("c", 1, Some(3)), ("c", 1, Some(8)), ("c", 1, Some(7)), ("c", 5, Some(0)), ("c", 1, Some(5)), ("c", 1, Some(9)), ("c", 5, Some(1)), ("c", 136, None), ("c", 5, Some(2)), ("c", 10, Some(200))];

/// Linux capability names by number, as `api::CAPS` (without `CAP_`).
fn cap_bit(name: &str) -> Result<u64, Refusal> {
    let n = name.strip_prefix("CAP_").unwrap_or(name);
    super::api::CAPS.iter().position(|c| *c == n).map(|i| 1u64 << i).ok_or_else(|| Refusal(format!("unknown capability {name:?}")))
}

fn cap_set(v: &Value, what: &str) -> Result<u64, Refusal> {
    match v {
        Value::Null => Ok(0),
        Value::Array(a) => a.iter().try_fold(0, |m, c| Ok(m | cap_bit(c.as_str().ok_or_else(|| Refusal(format!("capabilities.{what}: not a name")))?)?)),
        _ => no(format!("capabilities.{what}: not a list")),
    }
}

fn set(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => !s.is_empty(),
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
    }
}

/// Refuses keys of `obj` outside `known`.
fn only(obj: &Value, known: &[&str], what: &str) -> Result<(), Refusal> {
    if let Some(o) = obj.as_object() {
        for k in o.keys() {
            if !known.contains(&k.as_str()) {
                return no(format!("{what}.{k} is not supported by Kiri"));
            }
        }
    } else if !obj.is_null() {
        return no(format!("{what} must be an object"));
    }
    Ok(())
}

/// Refuses each of `keys` that is set.
fn refuse_set(obj: &Value, keys: &[&str], what: &str, why: &str) -> Result<(), Refusal> {
    for k in keys {
        if set(&obj[*k]) {
            return no(format!("{what}.{k}: {why}"));
        }
    }
    Ok(())
}

/// What the lowering decided, besides the engine spec: the mounts as the
/// Docker API's `HostConfig.Mounts` (made into guest lines by the same code
/// as Docker's), and whether the process wants a terminal.
#[derive(Debug, Clone)]
pub struct Lowered {
    pub spec: Spec,
    pub mounts: Vec<Value>,
    pub terminal: bool,
}

/// An OCI `process` (a task's init, or an exec) checked and lowered.
#[derive(Debug, Clone, PartialEq)]
pub struct Process {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub terminal: bool,
    pub uid: u64,
    pub gid: u64,
    /// additionalGids other than `gid`, as names for `GroupAdd`.
    pub groups: Vec<String>,
    /// bounding ∩ (effective ∪ permitted).
    pub keep: u64,
    /// Docker `Ulimits`.
    pub ulimits: Vec<Value>,
    pub no_new_privileges: bool,
}

/// Checks a `process` object: the same rules for a task's init and for
/// an exec, so neither can ask for more than the other.
pub fn process(p: &Value) -> Result<Process, Refusal> {
    if !p.is_object() {
        return no("spec.process is required");
    }
    only(
        p,
        &[
            "terminal", "consoleSize", "user", "args", "commandLine", "env", "cwd", "capabilities", "rlimits", "noNewPrivileges", "apparmorProfile", "oomScoreAdj",
            "selinuxLabel", "scheduler", "ioPriority", "execCPUAffinity",
        ],
        "process",
    )?;
    refuse_set(p, &["commandLine"], "process", "Windows only")?;
    refuse_set(p, &["scheduler", "ioPriority", "execCPUAffinity"], "process", "not supported: scheduling settings could starve the engine")?;
    for (k, ok) in [("apparmorProfile", "unconfined"), ("selinuxLabel", "")] {
        match p[k].as_str() {
            None | Some("") => {}
            Some(v) if v == ok => {}
            Some(v) => return no(format!("process.{k} {v:?}: Kiri's kernel has no such security module; leave it empty")),
        }
    }
    if let Some(adj) = p["oomScoreAdj"].as_i64()
        && !(-999..=1000).contains(&adj)
    {
        return no(format!("process.oomScoreAdj {adj}: must be in [-999, 1000]"));
    }
    let args: Vec<String> = p["args"].as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect()).unwrap_or_default();
    // Empty args are fine on a container record (containerd's own create
    // allows them); Tasks.Create refuses them, as runc does.
    let env: Vec<String> = p["env"].as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect()).unwrap_or_default();
    let cwd = p["cwd"].as_str().unwrap_or("/").to_owned();
    if !cwd.starts_with('/') {
        return no(format!("process.cwd {cwd:?} must be an absolute path"));
    }
    let terminal = p["terminal"].as_bool().unwrap_or(false);

    let u = &p["user"];
    only(u, &["uid", "gid", "umask", "additionalGids", "username"], "process.user")?;
    refuse_set(u, &["username"], "process.user", "Windows only")?;
    let (uid, gid) = (u["uid"].as_u64().unwrap_or(0), u["gid"].as_u64().unwrap_or(0));
    if uid > u32::MAX as u64 || gid > u32::MAX as u64 {
        return no("process.user: uid or gid out of range");
    }
    if let Some(m) = u["umask"].as_u64()
        && m != 0o022
    {
        return no(format!("process.user.umask {m:o}: only 022 is supported"));
    }
    // A gid that does not fit 32 bits would reach the guest as a group
    // name to look up in the image's /etc/group (review 1 L1).
    let mut groups: Vec<String> = Vec::new();
    for g in u["additionalGids"].as_array().into_iter().flatten() {
        let g = g.as_u64().filter(|g| *g < u32::MAX as u64).ok_or_else(|| Refusal(format!("process.user.additionalGids: {g} out of range")))?;
        if g != gid {
            groups.push(g.to_string());
        }
    }

    let c = &p["capabilities"];
    only(c, &["bounding", "effective", "inheritable", "permitted", "ambient"], "process.capabilities")?;
    if cap_set(&c["ambient"], "ambient")? != 0 {
        return no("process.capabilities.ambient: ambient capabilities are not supported");
    }
    cap_set(&c["inheritable"], "inheritable")?;
    let keep = cap_set(&c["bounding"], "bounding")? & (cap_set(&c["effective"], "effective")? | cap_set(&c["permitted"], "permitted")?);

    let mut ulimits = Vec::new();
    for r in p["rlimits"].as_array().into_iter().flatten() {
        only(r, &["type", "hard", "soft"], "process.rlimits[]")?;
        let t = r["type"].as_str().unwrap_or_default();
        let name = t.strip_prefix("RLIMIT_").ok_or_else(|| Refusal(format!("process.rlimits: unknown type {t:?}")))?.to_ascii_lowercase();
        let (soft, hard) = (r["soft"].as_u64().unwrap_or(0), r["hard"].as_u64().unwrap_or(0));
        // RLIM_INFINITY arrives as 2^64-1; Docker's ulimits take -1.
        let n = |v: u64| if v == u64::MAX { json!(-1) } else { json!(v) };
        ulimits.push(json!({"Name": name, "Soft": n(soft), "Hard": n(hard)}));
    }

    Ok(Process { args, env, cwd, terminal, uid, gid, groups, keep, ulimits, no_new_privileges: p["noNewPrivileges"].as_bool() == Some(true) })
}

/// Docker HostConfig limit fields for an OCI `linux.resources`' memory,
/// cpu, pids and unified keys; what Kiri cannot apply is refused.
/// Returns `(host_limit_fields, validated_unified_cgroup_v2_entries)`.
fn limit_fields(r: &Value) -> Result<(Map<String, Value>, Map<String, Value>), Refusal> {
    let mut host = Map::new();
    let mut unified = Map::new();
    let m = &r["memory"];
    only(m, &["limit", "reservation", "swap", "kernel", "kernelTCP", "swappiness", "disableOOMKiller", "useHierarchy", "checkBeforeUpdate"], "linux.resources.memory")?;
    refuse_set(m, &["kernel", "kernelTCP"], "linux.resources.memory", "kernel memory limits are not supported")?;
    if m["disableOOMKiller"].as_bool() == Some(true) {
        return no("linux.resources.memory.disableOOMKiller: not supported");
    }
    if let Some(v) = m["limit"].as_i64().filter(|v| *v > 0) {
        host.insert("Memory".into(), json!(v));
    }
    if let Some(v) = m["swap"].as_i64().filter(|v| *v != 0) {
        host.insert("MemorySwap".into(), json!(v));
    }
    let cpu = &r["cpu"];
    only(cpu, &["shares", "quota", "burst", "period", "realtimeRuntime", "realtimePeriod", "cpus", "mems", "idle"], "linux.resources.cpu")?;
    refuse_set(cpu, &["realtimeRuntime", "realtimePeriod"], "linux.resources.cpu", "real-time scheduling is not supported")?;
    refuse_set(cpu, &["burst", "idle"], "linux.resources.cpu", "not supported by Kiri")?;
    for (k, d) in [("shares", "CpuShares"), ("quota", "CpuQuota"), ("period", "CpuPeriod")] {
        if let Some(v) = cpu[k].as_i64() {
            host.insert(d.into(), json!(v));
        }
    }
    for (k, uk) in [("cpus", "cpuset.cpus"), ("mems", "cpuset.mems")] {
        if let Some(v) = cpu[k].as_str().filter(|s| !s.is_empty()) {
            if !super::hostopts::valid_cpuset(v) {
                return no(format!("linux.resources.cpu.{k}: invalid cpuset {v:?}"));
            }
            unified.insert(uk.into(), json!(v));
        }
    }
    for h in r["hugepageLimits"].as_array().into_iter().flatten() {
        only(h, &["pageSize", "limit"], "linux.resources.hugepageLimits[]")?;
        let ps = h["pageSize"].as_str().unwrap_or("");
        if !super::hostopts::valid_hugetlb_page_size(ps) {
            return no(format!("linux.resources.hugepageLimits: invalid pageSize {ps:?}"));
        }
        let Some(lim) = h["limit"].as_u64() else {
            return no(format!("linux.resources.hugepageLimits.{ps}: invalid limit"));
        };
        unified.insert(format!("hugetlb.{ps}.max"), json!(lim.to_string()));
    }
    let pids = &r["pids"];
    only(pids, &["limit"], "linux.resources.pids")?;
    if let Some(v) = pids["limit"].as_i64() {
        host.insert("PidsLimit".into(), json!(v));
    }
    if let Some(u) = r["unified"].as_object() {
        for (k, v) in u {
            let Some(val) = v.as_str() else {
                return no(format!("linux.resources.unified.{k}: expected string value"));
            };
            match k.as_str() {
                "memory.max" => {
                    if val != "max" {
                        host.insert("Memory".into(), json!(val.parse::<i64>().map_err(|_| Refusal(format!("linux.resources.unified.{k}: {val:?}")))?));
                    }
                }
                "pids.max" => {
                    if val != "max" {
                        host.insert("PidsLimit".into(), json!(val.parse::<i64>().map_err(|_| Refusal(format!("linux.resources.unified.{k}: {val:?}")))?));
                    }
                }
                "cpu.max" => {
                    let mut parts = val.split_ascii_whitespace();
                    let Some(quota_s) = parts.next() else {
                        return no(format!("linux.resources.unified.{k}: {val:?}"));
                    };
                    let period_s = parts.next();
                    if parts.next().is_some() {
                        return no(format!("linux.resources.unified.{k}: {val:?}"));
                    }
                    if quota_s != "max" {
                        let q: i64 = quota_s.parse().map_err(|_| Refusal(format!("linux.resources.unified.{k}: {val:?}")))?;
                        if q <= 0 {
                            return no(format!("linux.resources.unified.{k}: {val:?}"));
                        }
                        host.insert("CpuQuota".into(), json!(q));
                    }
                    if let Some(ps) = period_s {
                        let p: i64 = ps.parse().map_err(|_| Refusal(format!("linux.resources.unified.{k}: {val:?}")))?;
                        host.insert("CpuPeriod".into(), json!(p));
                    }
                }
                "cpu.weight" => {
                    let w: u64 = val.parse().map_err(|_| Refusal(format!("linux.resources.unified.{k}: {val:?}")))?;
                    if !(1..=10_000).contains(&w) {
                        return no(format!("linux.resources.unified.{k}: {val:?}"));
                    }
                    unified.insert(k.clone(), json!(val));
                }
                "memory.oom.group" => {
                    if !matches!(val, "0" | "1") {
                        return no(format!("linux.resources.unified.{k}: {val:?}"));
                    }
                    unified.insert(k.clone(), json!(val));
                }
                "memory.min" | "memory.low" | "memory.high" | "memory.swap.max" => {
                    if val != "max" && val.parse::<u64>().is_err() {
                        return no(format!("linux.resources.unified.{k}: {val:?}"));
                    }
                    unified.insert(k.clone(), json!(val));
                }
                "cpuset.cpus" | "cpuset.mems" => {
                    if !super::hostopts::valid_cpuset(val) {
                        return no(format!("linux.resources.unified.{k}: {val:?}"));
                    }
                    unified.insert(k.clone(), json!(val));
                }
                uk if super::hostopts::valid_hugetlb_key(uk) => {
                    if val != "max" && val.parse::<u64>().is_err() {
                        return no(format!("linux.resources.unified.{k}: {val:?}"));
                    }
                    unified.insert(k.clone(), json!(val));
                }
                _ => return no(format!("linux.resources.unified.{k}: not supported by Kiri")),
            }
        }
    }
    Ok((host, unified))
}

/// The limits an OCI `LinuxResources` (Tasks.Update) asks for, on top of
/// `base`; devices and the rest are refused, as at create.
pub fn update_limits(r: &Value, base: Limits) -> Result<Limits, Refusal> {
    only(r, &["devices", "memory", "cpu", "pids", "blockIO", "hugepageLimits", "network", "rdma", "unified"], "resources")?;
    refuse_set(r, &["blockIO", "network", "rdma"], "resources", "not supported by Kiri")?;
    if r["devices"].as_array().is_some_and(|d| d.iter().any(|d| d["allow"].as_bool() == Some(true))) {
        return no("resources.devices: device rules cannot change after create");
    }
    let (host, _) = limit_fields(r)?;
    super::api::limits_from(&Value::Object(host), base).map_err(|e| Refusal(super::engine::error_text(&e)))
}

/// Lowers an OCI spec (JSON). `owner` names the task's container.
pub fn lower(oci: &Value, owner: Owner, image: &str) -> Result<Lowered, Refusal> {
    only(
        oci,
        &["ociVersion", "process", "root", "hostname", "domainname", "mounts", "hooks", "annotations", "linux", "solaris", "windows", "vm", "zos"],
        "spec",
    )?;
    refuse_set(oci, &["windows", "solaris", "vm", "zos"], "spec", "Kiri runs Linux containers")?;
    refuse_set(oci, &["hooks"], "spec", "hooks run programs on the runtime host; Kiri does not run them")?;
    if !oci["ociVersion"].as_str().is_some_and(|v| v.starts_with("1.")) {
        return no("spec.ociVersion: only runtime-spec 1.x is supported");
    }

    // process
    let p = &oci["process"];
    let Process { args, env, cwd, terminal, uid, gid, groups, keep, ulimits, .. } = process(p)?;

    // root
    let root = &oci["root"];
    only(root, &["path", "readonly"], "root")?;
    let readonly_rootfs = root["readonly"].as_bool().unwrap_or(false);

    // linux
    let l = &oci["linux"];
    if !l.is_object() {
        return no("spec.linux is required: Kiri runs Linux containers");
    }
    only(
        l,
        &[
            "uidMappings", "gidMappings", "sysctl", "resources", "cgroupsPath", "namespaces", "devices", "seccomp", "rootfsPropagation", "maskedPaths", "readonlyPaths",
            "mountLabel", "intelRdt", "personality", "timeOffsets", "memoryPolicy", "netDevices",
        ],
        "linux",
    )?;
    refuse_set(l, &["uidMappings", "gidMappings"], "linux", "user namespaces are not supported (container root would be real root)")?;
    refuse_set(l, &["mountLabel", "intelRdt", "personality", "timeOffsets", "memoryPolicy", "netDevices"], "linux", "not supported by Kiri")?;
    let rootfs_prop = l["rootfsPropagation"].as_str();
    if let Some(rp) = rootfs_prop
        && !matches!(rp, "private" | "rprivate" | "slave" | "rslave" | "shared" | "rshared")
    {
        return no(format!("linux.rootfsPropagation: unknown propagation {rp:?}"));
    }
    if let Some(cp) = l["cgroupsPath"].as_str().filter(|s| !s.is_empty())
        && (cp.split('/').any(|seg| seg == "..") || cp.bytes().any(|b| b < 0x20 || b == 0x7f))
    {
        return no(format!("linux.cgroupsPath: invalid path {cp:?}"));
    }

    // Namespaces: new pid, ipc, uts and mount always; network new or the host's.
    let mut seen = std::collections::BTreeSet::new();
    for n in l["namespaces"].as_array().into_iter().flatten() {
        only(n, &["type", "path"], "linux.namespaces[]")?;
        let t = n["type"].as_str().unwrap_or_default().to_owned();
        if !seen.insert(t.clone()) {
            return no(format!("linux.namespaces: {t} given twice"));
        }
        match t.as_str() {
            "pid" | "ipc" | "uts" | "mount" | "network" | "cgroup" => {}
            "user" => return no("linux.namespaces: user namespaces are not supported"),
            "time" => return no("linux.namespaces: time namespaces are not supported"),
            other => return no(format!("linux.namespaces: unknown type {other:?}")),
        }
        if set(&n["path"]) {
            return no(format!("linux.namespaces: joining an existing {t} namespace by path is not supported"));
        }
    }
    for need in ["pid", "ipc", "uts", "mount"] {
        if !seen.contains(need) {
            return no(format!("linux.namespaces: a new {need} namespace is required (Kiri does not share the host's)"));
        }
    }
    let network_mode = if seen.contains("network") { "none" } else { "host" };

    // Seccomp: absent → Kiri's filter; allow-all → unconfined; custom → Kiri's
    // (a CRI container's Localhost profile is applied by the CRI at start).
    let s = &l["seccomp"];
    let mut security_opt = Vec::new();
    let allow_all = super::seccomp::allow_all(s);
    if s.is_object() {
        only(s, &["defaultAction", "defaultErrnoRet", "architectures", "flags", "listenerPath", "listenerMetadata", "syscalls"], "linux.seccomp")?;
        if set(&s["listenerPath"]) {
            return no("linux.seccomp.listenerPath: seccomp notify agents are not supported");
        }
    }
    if p["noNewPrivileges"].as_bool() == Some(true) {
        security_opt.push("no-new-privileges".to_owned());
    }

    // Devices and their cgroup rules.
    let masked_empty = !set(&l["maskedPaths"]);
    let readonly_empty = !set(&l["readonlyPaths"]);
    let has_allow_all_dev = l["resources"]["devices"].as_array().is_some_and(|ds| {
        ds.iter()
            .any(|d| d["allow"].as_bool() == Some(true) && d["type"].as_str().unwrap_or("a") == "a")
    });
    let privileged = masked_empty
        && readonly_empty
        && has_allow_all_dev
        && keep & cap_bit("SYS_ADMIN")? != 0
        && (s.is_null() || allow_all);
    if masked_empty && !privileged {
        return no("linux.maskedPaths: Kiri's hardening is a floor; an empty list is accepted only for a privileged container");
    }
    if matches!(rootfs_prop, Some("shared" | "rshared")) && !privileged {
        return no("linux.rootfsPropagation: shared propagation requires a privileged container");
    }
    if allow_all && !privileged {
        security_opt.push("seccomp=unconfined".to_owned());
    }
    let mut devices = Vec::new();
    for d in l["devices"].as_array().into_iter().flatten() {
        only(d, &["path", "type", "major", "minor", "fileMode", "uid", "gid"], "linux.devices[]")?;
        let path = d["path"].as_str().unwrap_or_default();
        if !privileged
            && (!path.starts_with("/dev/")
                || path == "/dev/"
                || path.contains(['\t', '\n', '\r', '\0'])
                || std::path::Path::new(path).components().any(|c| matches!(c, std::path::Component::ParentDir)))
        {
            return no(format!("linux.devices: path {path:?} must be a clean device path under /dev"));
        }
        match d["type"].as_str().unwrap_or_default() {
            "c" | "u" => devices.push(json!({"PathOnHost": path, "PathInContainer": path, "CgroupPermissions": "rwm"})),
            "b" if privileged => {}
            "b" => return no(format!("linux.devices: block device {path} needs a privileged container")),
            "p" => {}
            t => return no(format!("linux.devices: unknown type {t:?}")),
        }
    }
    let r = &l["resources"];
    only(r, &["devices", "memory", "cpu", "pids", "blockIO", "hugepageLimits", "network", "rdma", "unified"], "linux.resources")?;
    refuse_set(r, &["blockIO", "network", "rdma"], "linux.resources", "not supported by Kiri")?;
    let mut rules = Vec::new();
    for d in r["devices"].as_array().into_iter().flatten() {
        only(d, &["allow", "type", "major", "minor", "access"], "linux.resources.devices[]")?;
        if d["allow"].as_bool() != Some(true) {
            continue; // deny rules: everything is denied unless allowed
        }
        let t = d["type"].as_str().unwrap_or("a");
        let (major, minor) = (d["major"].as_i64(), d["minor"].as_i64());
        let access = d["access"].as_str().unwrap_or("rwm");
        if t == "c" && major.is_some() && DEFAULT_DEVICES.iter().any(|(dt, ma, mi)| *dt == t && Some(*ma) == major && *mi == minor) {
            continue;
        }
        match t {
            "a" | "b" if privileged => continue,
            "a" => return no("linux.resources.devices: allowing every device needs a privileged container"),
            "b" => return no("linux.resources.devices: block devices need a privileged container"),
            "c" if !privileged && major.is_none() => {
                return no("linux.resources.devices: wildcard character device rule needs a privileged container");
            }
            "c" => {}
            other => return no(format!("linux.resources.devices: unknown type {other:?}")),
        }
        let n = |v: Option<i64>| v.map_or("*".to_owned(), |v| v.to_string());
        rules.push(format!("{t} {}:{} {access}", n(major), n(minor)));
    }
    let (host, unified) = limit_fields(r)?;
    let limits: Limits = super::api::limits_from(&Value::Object(host), Limits::default()).map_err(|e| Refusal(super::engine::error_text(&e)))?;

    let sysctls = l["sysctl"].clone();

    // Mounts, as the Docker API's HostConfig.Mounts.
    let mut mounts = Vec::new();
    let mut tmpfs = Map::new();
    for mt in oci["mounts"].as_array().into_iter().flatten() {
        only(mt, &["destination", "type", "source", "options", "uidMappings", "gidMappings"], "mounts[]")?;
        refuse_set(mt, &["uidMappings", "gidMappings"], "mounts[]", "id-mapped mounts are not supported")?;
        let dst = mt["destination"].as_str().unwrap_or_default();
        if !dst.starts_with('/') {
            return no(format!("mounts: destination {dst:?} must be an absolute path"));
        }
        let opts: Vec<&str> = mt["options"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let bind = opts.iter().any(|o| *o == "bind" || *o == "rbind");
        let t = mt["type"].as_str().unwrap_or(if bind { "bind" } else { "" });
        let prop = opts
            .iter()
            .copied()
            .rev()
            .find(|o| matches!(*o, "private" | "rprivate" | "slave" | "rslave" | "shared" | "rshared"));
        if matches!(prop, Some("shared" | "rshared")) && !privileged {
            return no(format!("mounts: {dst}: shared propagation requires a privileged container"));
        }
        let clean = dst.trim_end_matches('/');
        // Kiri mounts these itself, hardened.
        if STANDARD.iter().any(|(d, types)| *d == clean && (types.is_empty() || types.contains(&t))) {
            continue;
        }
        // `rro` (recursively read-only) makes the mount and all submounts read-only;
        // `nro` (CRI non-recursive read-only) remounts only the mount point itself read-only.
        let rro = opts.iter().any(|o| *o == "rro");
        if rro && matches!(prop, Some("slave" | "rslave" | "shared" | "rshared")) {
            return no(format!("mounts: {dst}: recursive read-only (rro) requires private propagation"));
        }
        let ro = rro || opts.iter().any(|o| *o == "ro");
        let nro = ro && !rro && opts.iter().any(|o| *o == "nro");
        let has_z = opts.iter().any(|o| *o == "z");
        let has_big_z = opts.iter().any(|o| *o == "Z");
        let idmap = opts.iter().any(|o| *o == "idmap");
        if has_z && has_big_z {
            return no(format!("mounts: {dst}: cannot set both z and Z SELinux relabel options"));
        }
        match t {
            "bind" | "rbind" | "none" if bind || t != "none" => {
                let src = mt["source"].as_str().unwrap_or_default();
                let mut m = json!({"Type": "bind", "Source": src, "Target": dst, "ReadOnly": ro});
                let mut bind_opts = serde_json::Map::new();
                if let Some(p) = prop {
                    bind_opts.insert("Propagation".into(), json!(p));
                }
                if rro {
                    bind_opts.insert("ReadOnlyForceRecursive".into(), json!(true));
                } else if nro {
                    bind_opts.insert("ReadOnlyNonRecursive".into(), json!(true));
                }
                if idmap {
                    bind_opts.insert("IdMap".into(), json!(true));
                }
                if has_big_z {
                    bind_opts.insert("SELinuxRelabel".into(), json!("Z"));
                } else if has_z {
                    bind_opts.insert("SELinuxRelabel".into(), json!("z"));
                }
                if !bind_opts.is_empty() {
                    m["BindOptions"] = Value::Object(bind_opts);
                }
                mounts.push(m);
            }
            "tmpfs" => {
                let keep: Vec<&str> = opts.iter().copied().filter(|o| {
                    o.starts_with("size=") || o.starts_with("mode=") || o.starts_with("nr_inodes=") || matches!(*o, "ro" | "noexec" | "exec" | "nosuid" | "suid" | "nodev" | "dev")
                }).collect();
                tmpfs.insert(dst.to_owned(), json!(keep.join(",")));
            }
            "" => return no(format!("mounts: {dst}: a mount type is required")),
            other => return no(format!("mounts: {dst}: {other} mounts are not supported (Kiri mounts only binds and tmpfs a client describes)")),
        }
    }
    if !tmpfs.is_empty() {
        // Merged into the Mounts list by the caller through `Tmpfs`.
        mounts.push(json!({"__tmpfs": tmpfs}));
    }

    let caps = if privileged { 0 } else if keep == 0 { 1u64 << 63 } else { keep };
    let mut host_opts = json!({
        "Ulimits": ulimits,
        "Sysctls": sysctls,
        "Devices": devices,
        "DeviceCgroupRules": rules,
        "GroupAdd": groups,
        // Kiri's own floor with the client's paths added (a privileged
        // container has none).
        "MaskedPaths": floor_paths("MaskedPaths", &l["maskedPaths"], privileged),
        "ReadonlyPaths": floor_paths("ReadonlyPaths", &l["readonlyPaths"], privileged),
    });
    if let Some(adj) = p["oomScoreAdj"].as_i64() {
        host_opts["OomScoreAdj"] = json!(adj);
    }
    if !unified.is_empty() {
        host_opts["CgroupUnified"] = Value::Object(unified);
    }
    let spec = Spec {
        image: image.to_owned(),
        cmd: args,
        env,
        cwd,
        user: format!("{uid}:{gid}"),
        network_mode: network_mode.into(),
        labels: json!({}),
        tty: terminal,
        privileged,
        limits,
        caps,
        security_opt,
        readonly_rootfs,
        hostname: oci["hostname"].as_str().unwrap_or_default().to_owned(),
        domainname: oci["domainname"].as_str().unwrap_or_default().to_owned(),
        host_opts: super::hostopts::from_host(&host_opts),
        log_config: super::logfile::LogConfig { kind: "none".into(), ..Default::default() },
        owner: Some(owner),
        ..Default::default()
    };
    // The same validation a Docker create gets.
    spec.guest_opts(network_mode == "host").map_err(|e| Refusal(format!("{e:?}")))?;
    Ok(Lowered { spec, mounts, terminal })
}

/// The Docker API body `api::mounts` takes for these mounts.
pub fn mounts_body(mounts: &[Value]) -> Value {
    let mut list = Vec::new();
    let mut tmpfs = Value::Null;
    for m in mounts {
        if let Some(t) = m.get("__tmpfs") {
            tmpfs = t.clone();
        } else {
            list.push(m.clone());
        }
    }
    json!({"HostConfig": {"Mounts": list, "Tmpfs": tmpfs}})
}

/// `MaskedPaths` or `ReadonlyPaths` for the guest: none for a privileged
/// container, else Kiri's floor with the spec's paths added.
fn floor_paths(key: &str, given: &Value, privileged: bool) -> Value {
    if privileged {
        return json!([]);
    }
    let given: Vec<String> = given.as_array().into_iter().flatten().map(|p| p.as_str().map(str::to_owned).unwrap_or_else(|| p.to_string())).collect();
    json!(super::hostopts::with_floor(key, &given))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `ctr run` sends for `alpine` (oci.WithDefaultSpec on Linux).
    fn ctr_default() -> Value {
        json!({
            "ociVersion": "1.2.1",
            "process": {
                "user": {"uid": 0, "gid": 0, "additionalGids": [0, 10]},
                "args": ["sh"],
                "env": ["PATH=/usr/bin:/bin"],
                "cwd": "/",
                "capabilities": {
                    "bounding": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"],
                    "effective": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"],
                    "permitted": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"]
                },
                "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024}],
                "noNewPrivileges": true
            },
            "root": {"path": "rootfs"},
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"]},
                {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
                {"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"]},
                {"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]},
                {"destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue", "options": ["nosuid", "noexec", "nodev"]},
                {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"]},
                {"destination": "/run", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]}
            ],
            "linux": {
                "resources": {"devices": [
                    {"allow": false, "access": "rwm"},
                    {"allow": true, "type": "c", "major": 1, "minor": 3, "access": "rwm"},
                    {"allow": true, "type": "c", "major": 136, "access": "rwm"},
                    {"allow": true, "type": "c", "major": 10, "minor": 200, "access": "rwm"}
                ]},
                "cgroupsPath": "/default/x",
                "namespaces": [{"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}, {"type": "network"}],
                "maskedPaths": ["/proc/kcore"],
                "readonlyPaths": ["/proc/sys"]
            }
        })
    }

    fn owner() -> Owner {
        Owner { namespace: "default".into(), id: "c1".into() }
    }

    fn refused(f: impl FnOnce(&mut Value)) -> String {
        let mut s = ctr_default();
        f(&mut s);
        lower(&s, owner(), "alpine").expect_err("should be refused").0
    }

    #[test]
    fn ctr_default_spec_lowers_like_docker_run() {
        let l = lower(&ctr_default(), owner(), "alpine").unwrap();
        let s = &l.spec;
        assert_eq!(s.cmd, ["sh"]);
        assert_eq!(s.user, "0:0");
        assert_eq!(s.network_mode, "none");
        assert!(!s.privileged);
        assert_eq!(s.caps.count_ones(), 14);
        assert_eq!(s.caps & (1 << 21), 0, "no CAP_SYS_ADMIN");
        // No seccomp in the spec: Kiri's filter stays on.
        assert!(!s.security_opt.iter().any(|o| o.contains("unconfined")));
        assert!(s.security_opt.contains(&"no-new-privileges".to_owned()));
        assert_eq!(s.host_opts["GroupAdd"], json!(["10"]));
        assert!(s.host_opts["DeviceCgroupRules"].as_array().unwrap().is_empty());
        assert_eq!(s.owner, Some(owner()));
        // The floor's own paths add nothing; a client's extra ones reach the guest.
        let floor = s.guest_opts(false).unwrap();
        let masked = floor.iter().find(|o| o.starts_with("masked\t")).unwrap();
        assert!(masked.contains("\t/proc/kcore") && !masked.contains("/bin/ls"), "{floor:?}");
        let mut extra = ctr_default();
        extra["linux"]["maskedPaths"] = json!(["/proc/kcore", "/bin/ls"]);
        extra["linux"]["readonlyPaths"] = json!(["/tmp"]);
        let opts = lower(&extra, owner(), "alpine").unwrap().spec.guest_opts(false).unwrap();
        let has = |kind: &str, p: &str| opts.iter().any(|o| o.starts_with(kind) && o.split('\t').any(|x| x == p));
        assert!(has("masked\t", "/bin/ls") && has("masked\t", "/proc/kcore") && has("readonly\t", "/tmp") && has("readonly\t", "/proc/sys"), "{opts:?}");
        // Only /run is the client's own; the rest Kiri mounts itself.
        let body = mounts_body(&l.mounts);
        assert_eq!(body["HostConfig"]["Tmpfs"]["/run"], json!("nosuid,mode=755,size=65536k"));
        assert_eq!(body["HostConfig"]["Mounts"], json!([]));
    }

    #[test]
    fn privileged_is_docker_privileged() {
        let mut s = ctr_default();
        let all: Vec<String> = super::super::api::CAPS.iter().map(|c| format!("CAP_{c}")).collect();
        for set in ["bounding", "effective", "permitted"] {
            s["process"]["capabilities"][set] = json!(all);
        }
        s["linux"]["maskedPaths"] = Value::Null;
        s["linux"]["readonlyPaths"] = Value::Null;
        s["linux"]["resources"]["devices"] = json!([{"allow": true, "access": "rwm"}]);
        let l = lower(&s, owner(), "alpine").unwrap();
        assert!(l.spec.privileged);
    }

    #[test]
    fn refusals() {
        assert!(refused(|s| s["hooks"] = json!({"prestart": [{"path": "/bin/sh"}]})).contains("hooks"));
        assert!(refused(|s| s["windows"] = json!({"layerFolders": ["x"]})).contains("Linux"));
        assert!(refused(|s| s["linux"]["uidMappings"] = json!([{"containerID": 0, "hostID": 1000, "size": 1}])).contains("user namespaces"));
        assert!(refused(|s| s["linux"]["namespaces"].as_array_mut().unwrap().retain(|n| n["type"] != "pid")).contains("pid"));
        assert!(refused(|s| s["linux"]["namespaces"].as_array_mut().unwrap().retain(|n| n["type"] != "ipc")).contains("ipc"));
        assert!(refused(|s| s["linux"]["namespaces"].as_array_mut().unwrap().push(json!({"type": "user"}))).contains("user"));
        assert!(refused(|s| s["linux"]["namespaces"][4] = json!({"type": "network", "path": "/proc/1/ns/net"})).contains("path"));
        assert!(refused(|s| s["process"]["capabilities"]["ambient"] = json!(["CAP_SYS_ADMIN"])).contains("ambient"));
        assert!(refused(|s| s["process"]["apparmorProfile"] = json!("custom")).contains("apparmorProfile"));
        assert!(refused(|s| s["process"]["scheduler"] = json!({"policy": "SCHED_FIFO"})).contains("scheduler"));
        assert!(refused(|s| s["linux"]["maskedPaths"] = json!([])).contains("maskedPaths"));
        assert!(refused(|s| s["linux"]["resources"]["devices"] = json!([{"allow": true, "access": "rwm"}])).contains("privileged"));
        assert!(refused(|s| s["linux"]["devices"] = json!([{"path": "/dev/sda", "type": "b", "major": 8, "minor": 0}])).contains("block"));
        assert!(refused(|s| s["mounts"].as_array_mut().unwrap().push(json!({"destination": "/x", "type": "overlay", "source": "overlay", "options": ["lowerdir=/a"]}))).contains("overlay"));
        assert!(refused(|s| s["mounts"].as_array_mut().unwrap().push(json!({"destination": "/x", "type": "bind", "source": "/tmp", "options": ["rbind", "rshared"]}))).contains("privileged"));
        assert!(refused(|s| s["linux"]["rootfsPropagation"] = json!("rshared")).contains("privileged"));
        assert!(refused(|s| s["linux"]["seccomp"] = json!({"defaultAction": "SCMP_ACT_ALLOW", "listenerPath": "/run/x.sock"})).contains("listenerPath"));
        assert!(refused(|s| s["linux"]["newThing"] = json!(1)).contains("newThing"));
        assert!(refused(|s| s["process"]["user"]["umask"] = json!(0)).contains("umask"));
        assert!(refused(|s| s["linux"]["resources"]["cpu"] = json!({"realtimeRuntime": 1})).contains("real-time"));
    }

    #[test]
    fn seccomp_rules() {
        // Allow-all with no rules: unconfined, as Docker's --security-opt.
        let mut s = ctr_default();
        s["linux"]["seccomp"] = json!({"defaultAction": "SCMP_ACT_ALLOW"});
        assert!(lower(&s, owner(), "x").unwrap().spec.security_opt.contains(&"seccomp=unconfined".to_owned()));
        // A custom profile: Kiri's default filter.
        s["linux"]["seccomp"] = json!({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW"}]});
        assert!(!lower(&s, owner(), "x").unwrap().spec.security_opt.iter().any(|o| o.contains("unconfined")));
        // Malformed rules are not allow-all: never unconfined by a misread.
        for syscalls in [json!({}), json!("x"), json!(0)] {
            s["linux"]["seccomp"] = json!({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": syscalls});
            assert!(!lower(&s, owner(), "x").unwrap().spec.security_opt.iter().any(|o| o.contains("unconfined")), "{syscalls}");
        }
        // SYS_ADMIN alone is a capability, not privileged.
        let mut s = ctr_default();
        for set in ["bounding", "effective", "permitted"] {
            s["process"]["capabilities"][set].as_array_mut().unwrap().push(json!("CAP_SYS_ADMIN"));
        }
        let l = lower(&s, owner(), "x").unwrap();
        assert!(!l.spec.privileged);
        assert_ne!(l.spec.caps & (1 << 21), 0);
    }

    #[test]
    fn host_network_when_no_network_namespace() {
        let mut s = ctr_default();
        s["linux"]["namespaces"].as_array_mut().unwrap().retain(|n| n["type"] != "network");
        assert_eq!(lower(&s, owner(), "x").unwrap().spec.network_mode, "host");
    }

    #[test]
    fn privileged_shared_and_slave_mount_propagation() {
        let mut s = ctr_default();
        s["linux"]["rootfsPropagation"] = json!("rslave");
        s["mounts"].as_array_mut().unwrap().push(json!({
            "destination": "/mnt/slave",
            "type": "bind",
            "source": "/tmp",
            "options": ["rbind", "rw", "rslave"],
        }));
        let l = lower(&s, owner(), "x").unwrap();
        assert_eq!(l.mounts[0]["BindOptions"]["Propagation"], json!("rslave"));

        // Privileged container may use rshared.
        let mut p = ctr_default();
        p["linux"]["maskedPaths"] = json!([]);
        p["linux"]["readonlyPaths"] = json!([]);
        p["linux"]["resources"]["devices"] = json!([{"allow": true, "type": "a", "access": "rwm"}]);
        p["linux"]["rootfsPropagation"] = json!("rshared");
        for set in ["bounding", "effective", "permitted"] {
            p["process"]["capabilities"][set] = json!(["CAP_SYS_ADMIN"]);
        }
        p["mounts"].as_array_mut().unwrap().push(json!({
            "destination": "/mnt/shared",
            "type": "bind",
            "source": "/tmp",
            "options": ["rbind", "rw", "rshared"],
        }));
        let lp = lower(&p, owner(), "x").unwrap();
        assert!(lp.spec.privileged);
        assert_eq!(lp.mounts[0]["BindOptions"]["Propagation"], json!("rshared"));
    }

    #[test]
    fn additional_gids_out_of_range_are_refused() {
        let mut s = ctr_default();
        s["process"]["user"]["additionalGids"] = json!([10, 4294967296u64]);
        assert!(lower(&s, owner(), "x").is_err(), "a gid past 32 bits became a group name lookup");
        s["process"]["user"]["additionalGids"] = json!([10, -1]);
        assert!(lower(&s, owner(), "x").is_err());
        s["process"]["user"]["additionalGids"] = json!([10, 20]);
        assert!(lower(&s, owner(), "x").is_ok());
    }

    #[test]
    fn binds_go_through_the_docker_rules() {
        let mut s = ctr_default();
        s["mounts"].as_array_mut().unwrap().push(json!({"destination": "/host", "type": "bind", "source": "/", "options": ["rbind", "ro"]}));
        let l = lower(&s, owner(), "x").unwrap();
        assert_eq!(mounts_body(&l.mounts)["HostConfig"]["Mounts"], json!([{"Type": "bind", "Source": "/", "Target": "/host", "ReadOnly": true}]));
    }

    #[test]
    fn cgroup_v2_unified_resources_for_kubelet() {
        let mut s = ctr_default();
        s["linux"]["resources"]["unified"] = json!({
            "memory.oom.group": "1",
            "memory.min": "0",
            "memory.low": "67108864",
            "memory.high": "max",
            "memory.swap.max": "0",
            "memory.max": "134217728",
            "pids.max": "256",
            "cpu.weight": "200",
            "cpu.max": "50000 100000",
        });
        let l = lower(&s, owner(), "x").unwrap();
        assert_eq!(l.spec.limits.memory_max, 134_217_728);
        assert_eq!(l.spec.limits.pids_max, 256);
        assert_eq!(l.spec.limits.cpu_quota, 50_000);
        assert_eq!(l.spec.limits.cpu_period, 100_000);
        assert_eq!(l.spec.host_opts["CgroupUnified"]["memory.oom.group"], json!("1"));
        assert_eq!(l.spec.host_opts["CgroupUnified"]["memory.low"], json!("67108864"));

        // CRI memory_swap_limit_in_bytes lowers via linux.resources.memory.swap so swap_max=0 on swap-enabled hosts.
        let mut s_oom = ctr_default();
        s_oom["linux"]["resources"]["memory"] = json!({"limit": 15_728_640, "swap": 15_728_640});
        let l_oom = lower(&s_oom, owner(), "x").unwrap();
        assert_eq!(l_oom.spec.limits.memory_max, 15_728_640);
        assert_eq!(l_oom.spec.limits.memory_swap, 15_728_640);
        assert_eq!(l_oom.spec.limits.wire().swap_max, 0);

        // Invalid values and unknown unified keys are still refused.
        assert!(refused(|s| s["linux"]["resources"]["unified"] = json!({"memory.oom.group": "2"})).contains("memory.oom.group"));
        assert!(refused(|s| s["linux"]["resources"]["unified"] = json!({"memory.low": "-5"})).contains("memory.low"));
        assert!(refused(|s| s["linux"]["resources"]["unified"] = json!({"io.max": "8:0 rbps=1048576"})).contains("not supported"));
    }

    #[test]
    fn security_audit_spec_regressions() {
        // H6: partial privileged (no allow-all device rule) must NOT promote to privileged
        // and therefore refuses empty maskedPaths.
        let mut partial = ctr_default();
        partial["linux"]["maskedPaths"] = json!([]);
        partial["linux"]["readonlyPaths"] = json!([]);
        partial["linux"]["seccomp"] = serde_json::Value::Null;
        for set in ["bounding", "effective", "permitted"] {
            partial["process"]["capabilities"][set] = json!(["CAP_SYS_ADMIN"]);
        }
        let err = lower(&partial, owner(), "x").unwrap_err();
        assert!(err.to_string().contains("maskedPaths"), "unexpected error: {err}");

        // H7: wildcard char device rule refused for unprivileged container.
        assert!(refused(|s| {
            s["linux"]["resources"]["devices"] = json!([{"allow": true, "type": "c", "access": "rwm"}]);
        })
        .contains("wildcard"));

        // C1: unprivileged linux.devices path must be clean and strictly beneath /dev/.
        for bad in ["/dev/", "/etc/shadow", "/dev/../etc/passwd"] {
            assert!(
                refused(|s| {
                    s["linux"]["devices"] = json!([{"path": bad, "type": "c", "major": 1, "minor": 3}]);
                })
                .contains("under /dev"),
                "device path {bad:?} must fail"
            );
        }

        // rro + SELinux relabel + cpuset + hugepageLimits lowering.
        let mut ext = ctr_default();
        ext["mounts"].as_array_mut().unwrap().push(json!({
            "destination": "/data",
            "type": "bind",
            "source": "/tmp/data",
            "options": ["rbind", "ro", "rro", "rprivate", "Z"]
        }));
        ext["linux"]["resources"]["cpu"] = json!({"cpus": "0-1", "mems": "0"});
        ext["linux"]["resources"]["hugepageLimits"] = json!([{"pageSize": "2MB", "limit": 2097152}]);
        let l = lower(&ext, owner(), "x").unwrap();
        assert_eq!(l.spec.host_opts["CgroupUnified"]["cpuset.cpus"], json!("0-1"));
        assert_eq!(l.spec.host_opts["CgroupUnified"]["cpuset.mems"], json!("0"));
        assert_eq!(l.spec.host_opts["CgroupUnified"]["hugetlb.2MB.max"], json!("2097152"));
        let bind_opts = &mounts_body(&l.mounts)["HostConfig"]["Mounts"][0]["BindOptions"];
        assert_eq!(bind_opts["ReadOnlyForceRecursive"], json!(true));
        assert_eq!(bind_opts["SELinuxRelabel"], json!("Z"));

        // rro with non-private propagation or conflicting z/Z is refused.
        assert!(refused(|s| {
            s["mounts"].as_array_mut().unwrap().push(json!({
                "destination": "/data",
                "type": "bind",
                "source": "/tmp/data",
                "options": ["rbind", "ro", "rro", "rslave"]
            }));
        })
        .contains("private"));
        assert!(refused(|s| {
            s["mounts"].as_array_mut().unwrap().push(json!({
                "destination": "/data",
                "type": "bind",
                "source": "/tmp/data",
                "options": ["rbind", "rw", "z", "Z"]
            }));
        })
        .contains("z and Z"));
    }
}

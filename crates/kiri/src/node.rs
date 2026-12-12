//! Node mode: Kiri as the runtime of a Kubernetes node, on a systemd Linux
//! host (design D, "Node mode"). `node = true` in `/etc/kiri/cri.toml`,
//! written by `kiri node enable`, turns it on.
//!
//! - The daemon learns the mode from [`node_mode`] alone, and passes
//!   `--node` to kiri-init, which never reads `cri.toml`.
//! - `kiri node enable` and `disable` switch `kiri.service` between its two
//!   layouts. They stop the unit first, so nothing of one layout runs on
//!   into the other.
//! - In node mode the unit's own cgroup gets no controllers (kiri-init puts
//!   containers under `/sys/fs/cgroup/kiri`), and `node.conf` adds
//!   `KillMode=process`. A daemon that finds controllers there anyway exits
//!   [`EX_CONFIG`].
//!
//! `cri.toml` is read here and nowhere else: its top-level `key = value`
//! lines, with the values a known key takes. Anything else is an error, so
//! a mistyped key never leaves a setting silently unset.

use std::io;

/// The node's CRI settings.
pub const CRI_TOML: &str = "/etc/kiri/cri.toml";

/// sysexits' EX_CONFIG: what the daemon exits with when only a person can
/// fix what it found. `node.conf` keeps systemd from restarting it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const EX_CONFIG: i32 = 78;

#[cfg(target_os = "linux")]
const NODE_CONF: &str = "/etc/systemd/system/kiri.service.d/node.conf";
#[cfg(target_os = "linux")]
const NODE_CONF_TEXT: &str = include_str!("../../../packaging/linux/kiri.service.d/node.conf");

const USAGE: &str = "usage: kiri node enable [--yes] | disable [--yes]   Kiri as a Kubernetes node's runtime (Linux hosts with systemd)";

/// Each key `cri.toml` may hold, and whether it takes `true`/`false` or a
/// string.
const KEYS: [(&str, Kind); 4] = [("node", Kind::Bool), ("seccomp_root", Kind::Str), ("cni_conf_dir", Kind::Str), ("cni_bin_dirs", Kind::Str)];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Bool,
    Str,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(bool),
    Str(String),
}

/// What `cri.toml` holds.
#[derive(Debug, Default, PartialEq)]
pub struct CriToml {
    values: Vec<(String, Value)>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl CriToml {
    /// The text of the file, checked whole: top-level keys only (no
    /// tables), each known and set once, `#` comments.
    pub fn parse(text: &str) -> Result<CriToml, String> {
        let mut values: Vec<(String, Value)> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let at = |why: String| format!("{CRI_TOML} line {}: {why}", n + 1);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                return Err(at("tables are not read: put every key at the top level".into()));
            }
            let Some((key, value)) = line.split_once('=') else { return Err(at("expected key = value".into())) };
            let key = key.trim();
            let Some(&(_, kind)) = KEYS.iter().find(|(k, _)| *k == key) else {
                let known: Vec<&str> = KEYS.iter().map(|(k, _)| *k).collect();
                return Err(at(format!("unknown key {key:?} (known: {})", known.join(", "))));
            };
            if values.iter().any(|(k, _)| k == key) {
                return Err(at(format!("{key} is set twice")));
            }
            let value = match kind {
                Kind::Bool => bool_value(value.trim()).map(Value::Bool).ok_or_else(|| at(format!("{key} must be true or false")))?,
                Kind::Str => string_value(value.trim()).map(|s| Value::Str(s.to_owned())).ok_or_else(|| at(format!("{key} must be a quoted string without escapes")))?,
            };
            values.push((key.to_owned(), value));
        }
        Ok(CriToml { values })
    }

    /// `node = true`.
    pub fn node(&self) -> bool {
        self.values.iter().any(|(k, v)| k == "node" && *v == Value::Bool(true))
    }

    /// A string key, if set: `seccomp_root`, for localhost seccomp profiles,
    /// which read it here once they come; `cni_conf_dir` and `cni_bin_dirs`
    /// (colon-separated), read by the daemon's CNI.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn string(&self, key: &str) -> Option<&str> {
        self.values.iter().find_map(|(k, v)| match v {
            Value::Str(s) if k == key => Some(s.as_str()),
            _ => None,
        })
    }
}

/// `true` or `false`, then nothing but a comment.
fn bool_value(v: &str) -> Option<bool> {
    let (word, rest) = v.split_once(|c: char| c.is_whitespace() || c == '#').map_or((v, ""), |(w, _)| (w, &v[w.len()..]));
    let rest = rest.trim();
    if !(rest.is_empty() || rest.starts_with('#')) {
        return None;
    }
    match word {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// A basic ("...") string without escapes, or a literal ('...') one, then
/// nothing but a comment.
fn string_value(v: &str) -> Option<&str> {
    let q = v.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let end = v[1..].find(q)? + 1;
    let s = &v[1..end];
    let rest = v[end + 1..].trim();
    (!(q == '"' && s.contains('\\')) && (rest.is_empty() || rest.starts_with('#'))).then_some(s)
}

/// The file's text with `node = true` (`on`) or without the key. The rest is
/// kept as it was; a file that does not parse is left for a person to fix.
/// `None`: nothing would be left in it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn with_node(text: Option<&str>, on: bool) -> Result<Option<String>, String> {
    let text = text.unwrap_or_default();
    CriToml::parse(text)?;
    let kept: Vec<&str> = text.lines().filter(|l| l.split_once('=').is_none_or(|(k, _)| k.trim() != "node" || l.trim_start().starts_with('#'))).collect();
    let mut out = String::new();
    if on {
        out.push_str("node = true\n");
    }
    for l in &kept {
        out.push_str(l);
        out.push('\n');
    }
    Ok((on || kept.iter().any(|l| !l.trim().is_empty())).then_some(out))
}

/// The settings, read once. No file: none set.
#[cfg(target_os = "linux")]
pub fn cri_toml() -> Result<&'static CriToml, String> {
    static READ: std::sync::OnceLock<Result<CriToml, String>> = std::sync::OnceLock::new();
    READ.get_or_init(|| match std::fs::read_to_string(CRI_TOML) {
        Ok(text) => CriToml::parse(&text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(CriToml::default()),
        Err(e) => Err(format!("{CRI_TOML}: {e}")),
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// Whether this daemon runs a node: the one place the daemon asks.
#[cfg(target_os = "linux")]
pub fn node_mode() -> bool {
    cri_toml().is_ok_and(CriToml::node)
}

/// The cgroup of the unit a process runs in, from its `/proc/<pid>/cgroup`:
/// the deepest `*.service` on its path (below it, today's layout keeps the
/// daemon in `kiri-host`), or its own cgroup outside systemd.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unit_cgroup(proc_cgroup: &str) -> String {
    let own = proc_cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("/").trim();
    let parts: Vec<&str> = own.split('/').collect();
    match parts.iter().rposition(|p| p.ends_with(".service")) {
        Some(i) => parts[..=i].join("/"),
        None => own.to_owned(),
    }
}

/// The controllers enabled in a cgroup (relative to the cgroup2 root) for
/// its children; empty when it has none or is gone.
#[cfg(target_os = "linux")]
fn subtree_control(cgroup: &str) -> String {
    ["/sys/fs/cgroup", "/sys/fs/cgroup/unified"]
        .iter()
        .find_map(|root| std::fs::read_to_string(format!("{root}{cgroup}/cgroup.subtree_control")).ok())
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// What a daemon checks before anything else: that it can read `cri.toml`,
/// and, on a node, that its unit's cgroup hands down no controllers. With
/// those and `KillMode=process`, systemd cannot start the next daemon in
/// that cgroup (cgroup v2's no-internal-process rule: 219/CGROUP), so
/// the daemon stops here, saying what to do.
#[cfg(target_os = "linux")]
pub fn check_at_start() -> Result<(), String> {
    if !cri_toml()?.node() {
        return Ok(());
    }
    let own = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("/proc/self/cgroup: {e}"))?;
    let unit = unit_cgroup(&own);
    let enabled = subtree_control(&unit);
    if enabled.is_empty() {
        return Ok(());
    }
    crate::diag::error!("controllers in the unit's cgroup", cgroup = &unit, controllers = &enabled);
    Err("kiri.service has controllers enabled in its own cgroup: run `kiri node enable` again".into())
}

/// `kiri node enable | disable [--yes]`.
pub fn run(args: &[String]) -> io::Result<()> {
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let (on, rest) = match args.first().map(String::as_str) {
        Some("enable") => (true, &args[1..]),
        Some("disable") => (false, &args[1..]),
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            return Ok(());
        }
        _ => return Err(usage()),
    };
    let yes = match rest {
        [] => false,
        [y] if y == "--yes" || y == "-y" => true,
        _ => return Err(usage()),
    };
    #[cfg(target_os = "linux")]
    return switch(on, yes);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (on, yes);
        Err(io::Error::other("node mode is for Linux hosts with systemd. Here Kiri's engine runs in a VM, where `kiri k8s start` runs Kubernetes"))
    }
}

#[cfg(target_os = "linux")]
fn switch(on: bool, yes: bool) -> io::Result<()> {
    use crate::hostaccess::{must, tool_cmd};
    let verb = if on { "enable" } else { "disable" };
    let systemctl = preflight(verb)?;
    let sc = |args: &[&str]| must(tool_cmd(&systemctl).args(args).stdin(std::process::Stdio::null()), &format!("systemctl {}", args.join(" ")));
    let text = match std::fs::read_to_string(CRI_TOML) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io::Error::new(e.kind(), format!("{CRI_TOML}: {e}"))),
    };
    let new = with_node(text.as_deref(), on).map_err(io::Error::other)?;
    let running = running_containers();
    if running > 0 && !yes {
        return Err(io::Error::other(format!(
            "{running} container(s) run here (pod sandboxes count): Kiri restarts to turn node mode {}, which stops them. Run `kiri node {verb} --yes` to go ahead",
            if on { "on" } else { "off" }
        )));
    }
    // Taken before the stop: an inactive unit shows none.
    let cgroup = Some(show(&systemctl, "ControlGroup")).filter(|c| c.starts_with('/')).unwrap_or_else(|| "/system.slice/kiri.service".into());
    // Piece 3s-2 (design.md K12): run the node stop path (stopping pod keepers
    // and releasing CNI leases via DEL) before stopping kiri.service or killing
    // leftovers — covers `kiri node disable` and repeated `kiri node enable`.
    if !crate::daemon::keepers::list_live_keepers(&crate::daemon::keepers::default_root()).is_empty() {
        crate::keeper_cli::stop_node_pods()?;
    }
    sc(&["stop", "kiri"])?;
    // With node.conf already in place (enable run again), what the daemon
    // left keeps running after the stop: it gets a moment, then SIGKILL.
    if !unit_empty(&cgroup, 10) {
        let _ = sc(&["kill", "--kill-who=all", "--signal=SIGKILL", "kiri"]);
        if !unit_empty(&cgroup, 10) {
            return Err(io::Error::other(format!("processes still run in {cgroup} after `systemctl stop kiri`")));
        }
    }
    // node.conf only with the flag: KillMode=process with today's layout
    // breaks the next restart, the other way round is today's KillMode.
    if on {
        write_file(CRI_TOML, new.as_deref())?;
        write_file(NODE_CONF, Some(NODE_CONF_TEXT))?;
    } else {
        write_file(NODE_CONF, None)?;
        let _ = std::fs::remove_dir(std::path::Path::new(NODE_CONF).parent().unwrap_or(std::path::Path::new("/")));
        write_file(CRI_TOML, new.as_deref())?;
    }
    sc(&["daemon-reload"])?;
    let _ = sc(&["reset-failed", "kiri"]);
    if on {
        ensure_selinux_runtime_exec_label();
        // Fresh headless .deb/.rpm installs leave kiri.service disabled; enable
        // it here so a Kubernetes node starts Kiri automatically across reboots.
        sc(&["enable", "--now", "kiri"])?;
    } else {
        sc(&["start", "kiri"])?;
    }
    wait_up(&systemctl)?;
    // Off, the unit's own KillMode, whatever it is, only not node.conf's.
    let kill_mode = show(&systemctl, "KillMode");
    if on != (kill_mode == "process") {
        return Err(io::Error::other(format!("kiri.service has KillMode={kill_mode} with node mode {}: another drop-in sets it (systemctl cat kiri)", if on { "on" } else { "off" })));
    }
    let enabled = subtree_control(&show(&systemctl, "ControlGroup"));
    if on && !enabled.is_empty() {
        return Err(io::Error::other(format!("kiri.service's cgroup still hands down controllers ({enabled}): stop it and run `kiri node enable` again")));
    }
    println!(
        "{}",
        if on {
            "Node mode is on: kiri.service runs with KillMode=process, and containers run under /sys/fs/cgroup/kiri"
        } else {
            "Node mode is off: kiri.service is back to its own settings"
        }
    );
    Ok(())
}

/// On SELinux hosts with `container-selinux`, best-effort labels `kiri` and
/// sibling `kiri-init` as `container_runtime_exec_t` so systemd launches
/// `kiri.service` in `container_runtime_t` (matching containerd/crio/runc and
/// permitting `spc_t` transitions for privileged pods). No-op when SELinux is
/// absent or `container-selinux` is not installed.
#[cfg(target_os = "linux")]
fn ensure_selinux_runtime_exec_label() {
    if !std::path::Path::new("/sys/fs/selinux/enforce").exists() {
        return;
    }
    let Some(chcon) = crate::hostaccess::find_tool("chcon") else {
        return;
    };
    let mut targets = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let init = dir.join("kiri-init");
            if init.is_file() {
                targets.push(init);
            }
        }
        targets.push(exe);
    }
    for bin in ["/usr/bin/kiri", "/usr/bin/kiri-init"] {
        let p = std::path::PathBuf::from(bin);
        if p.is_file() && !targets.contains(&p) {
            targets.push(p);
        }
    }
    if targets.is_empty() {
        return;
    }
    let mut cmd = crate::hostaccess::tool_cmd(&chcon);
    cmd.args(["-t", "container_runtime_exec_t"]);
    for t in &targets {
        cmd.arg(t);
    }
    let _ = cmd.stdin(std::process::Stdio::null()).output();
}

/// Root, systemd and `kiri.service`; on WSL the engine is Kiri for
/// Windows'. Returns systemctl.
#[cfg(target_os = "linux")]
fn preflight(verb: &str) -> io::Result<std::path::PathBuf> {
    // SAFETY: geteuid cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("run it as root: sudo kiri node {verb}")));
    }
    if crate::daemon::rofs::is_wsl() {
        return Err(io::Error::other("in WSL, Kiri's engine belongs to Kiri for Windows: node mode is for Linux hosts with systemd"));
    }
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        return Err(io::Error::other("node mode needs systemd, which does not run this host"));
    }
    let systemctl = crate::hostaccess::find_tool("systemctl").ok_or_else(|| io::Error::other("systemctl not found in system directories"))?;
    if show(&systemctl, "LoadState") != "loaded" {
        return Err(io::Error::other("kiri.service is not installed: install the kiri package first"));
    }
    Ok(systemctl)
}

/// One property of `kiri.service`.
#[cfg(target_os = "linux")]
fn show(systemctl: &std::path::Path, property: &str) -> String {
    crate::hostaccess::tool_cmd(systemctl)
        .args(["show", "kiri", "-p", property, "--value"])
        .stdin(std::process::Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Containers running on this engine, pod sandboxes among them: populated
/// node-agent container cgroups plus live per-pod keepers (Piece 3s-2, K12).
#[cfg(target_os = "linux")]
fn running_containers() -> usize {
    let keepers = crate::daemon::keepers::list_live_keepers(&crate::daemon::keepers::default_root()).len();
    let agent_ctrs = (|| -> usize {
        let Ok(dir) = std::fs::read_to_string("/var/lib/kiri/agent.cgroup") else { return 0 };
        let dir = std::path::Path::new(dir.trim());
        if !dir.starts_with("/sys/fs/cgroup/") {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
        entries
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit())))
            .filter(|e| std::fs::read_to_string(e.path().join("cgroup.events")).is_ok_and(|s| s.lines().any(|l| l == "populated 1")))
            .count()
    })();
    keepers + agent_ctrs
}

/// Waits up to `secs` for the unit's cgroup to hold no process.
#[cfg(target_os = "linux")]
fn unit_empty(cgroup: &str, secs: u64) -> bool {
    let events = format!("/sys/fs/cgroup{cgroup}/cgroup.events");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        match std::fs::read_to_string(&events) {
            Ok(s) if s.lines().any(|l| l == "populated 1") => {}
            _ => return true,
        }
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Waits for the engine to answer, or the unit to fail.
#[cfg(target_os = "linux")]
fn wait_up(systemctl: &std::path::Path) -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while std::time::Instant::now() < deadline {
        if !matches!(show(systemctl, "ActiveState").as_str(), "active" | "activating") {
            break;
        }
        if crate::client::alive() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err(io::Error::other("Kiri's engine didn't start: journalctl -u kiri says why"))
}

/// Writes a root-owned 0644 file whole (temporary file, fsync, rename), or
/// removes it (`None`).
#[cfg(target_os = "linux")]
fn write_file(path: &str, text: Option<&str>) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let path = std::path::Path::new(path);
    let err = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let Some(text) = text else {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(err(e)),
            _ => Ok(()),
        };
    };
    let dir = path.parent().unwrap_or(std::path::Path::new("/"));
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir).map_err(err)?;
    let tmp = dir.join(format!(".{}.{}", path.file_name().and_then(|n| n.to_str()).unwrap_or("new"), std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp).map_err(err)?;
    let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(err)?;
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_node_and_the_other_known_keys() {
        let c = CriToml::parse("# a node\nnode = true # on\nseccomp_root = '/var/lib/kubelet/seccomp'\n").unwrap();
        assert!(c.node());
        assert_eq!(c.string("seccomp_root"), Some("/var/lib/kubelet/seccomp"));
        assert!(!CriToml::parse("node = false").unwrap().node());
        assert!(!CriToml::parse("").unwrap().node());
        assert_eq!(CriToml::parse("seccomp_root = \"/x\"").unwrap().string("seccomp_root"), Some("/x"));
    }

    #[test]
    fn refuses_what_it_cannot_read_rather_than_skipping_it() {
        for bad in [
            "nodes = true",
            "node = yes",
            "node = \"true\"",
            "node = true\nnode = false",
            "node = true false",
            "[cri]\nnode = true",
            "node",
            "seccomp_root = \"/a\\\\b\"",
            "seccomp_root = /x",
        ] {
            assert!(CriToml::parse(bad).is_err(), "{bad:?} parsed");
        }
        assert!(CriToml::parse("nodes = true").unwrap_err().contains("line 1: unknown key \"nodes\""));
    }

    #[test]
    fn enable_and_disable_change_only_the_node_line() {
        assert_eq!(with_node(None, true).unwrap().as_deref(), Some("node = true\n"));
        assert_eq!(with_node(Some("node = true\n"), false).unwrap(), None);
        let other = "# kubelet --root-dir=/data\nseccomp_root = \"/data/seccomp\"\n";
        let on = with_node(Some(other), true).unwrap().unwrap();
        assert_eq!(on, format!("node = true\n{other}"));
        assert_eq!(with_node(Some(&on), true).unwrap().unwrap(), on);
        assert_eq!(with_node(Some(&on), false).unwrap().as_deref(), Some(other));
        assert_eq!(with_node(Some("node = false\n# node = true\n"), true).unwrap().as_deref(), Some("node = true\n# node = true\n"));
        assert!(with_node(Some("node = maybe\n"), true).is_err());
    }

    #[test]
    fn the_unit_cgroup_is_the_service_above_the_daemon() {
        assert_eq!(unit_cgroup("0::/system.slice/kiri.service\n"), "/system.slice/kiri.service");
        assert_eq!(unit_cgroup("0::/system.slice/kiri.service/kiri-host\n"), "/system.slice/kiri.service");
        assert_eq!(unit_cgroup("12:pids:/x\n0::/user.slice/user-1000.slice/session-3.scope\n"), "/user.slice/user-1000.slice/session-3.scope");
        assert_eq!(unit_cgroup("0::/system.slice/kiri.services-x\n"), "/system.slice/kiri.services-x");
        assert_eq!(unit_cgroup(""), "/");
    }

    #[test]
    fn node_conf_is_what_the_design_installs() {
        let conf = include_str!("../../../packaging/linux/kiri.service.d/node.conf");
        let settings: Vec<&str> = conf.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).collect();
        assert_eq!(settings, ["[Service]", "KillMode=process", "RestartPreventExitStatus=78", "ManagedOOMPreference=omit"]);
    }
}

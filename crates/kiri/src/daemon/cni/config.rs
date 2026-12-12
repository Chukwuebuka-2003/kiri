//! Which network a node's CNI conf dir names, and whether Kiri may run it
//! (design D, Q2 "Trust in the conf and bin dirs" and "Choosing a
//! conflist").
//!
//! - The conf dir's `*.conf`, `*.conflist` and `*.json`, in name order: the
//!   first that parses wins, as libcni parses it. A `.conf` or `.json` is one
//!   plugin, wrapped into a list. Other names, such as Cilium's
//!   `*.cilium_bak`, are never read.
//! - The winner is then held to Kiri's rules: a spec version Kiri speaks,
//!   plugin types that are plain names, the file and every plugin binary
//!   root-only, every binary present. Failing one makes the network not
//!   ready, with the reason. It never falls through to the next file, so
//!   pods never land on a stale network while a CNI is still installing.
//! - Root-only: the path is walked from `/` the way the kernel resolves it,
//!   symlinks followed, and every directory passed through (those holding a
//!   symlink too) and the final file must be owned by root and not writable
//!   by group or others. A binary is then opened without following a link
//!   and checked again on its descriptor: that descriptor is what runs.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

/// The spec versions Kiri speaks, oldest first.
pub const VERSIONS: [&str; 5] = ["0.3.0", "0.3.1", "0.4.0", "1.0.0", "1.1.0"];

/// The conf dir's names that are read, as libcni and go-cni list them.
const EXTENSIONS: [&str; 3] = [".conf", ".conflist", ".json"];

/// Who must own what Kiri reads a network from or runs.
#[derive(Clone, Debug)]
pub struct Trust {
    uid: u32,
    /// Where the checks start: its ancestors are not checked. `/` on a node.
    from: PathBuf,
}

impl Trust {
    /// Owned by root, all the way from `/`.
    pub fn root() -> Trust {
        Trust { uid: 0, from: PathBuf::from("/") }
    }

    /// The tests' trust: the given uid, from a directory down.
    #[cfg(test)]
    pub fn below(from: &Path, uid: u32) -> Trust {
        Trust { uid, from: fs::canonicalize(from).expect("test root") }
    }

    fn check(&self, path: &Path, m: &fs::Metadata) -> Result<(), Walk> {
        if path != self.from && self.from.starts_with(path) {
            return Ok(());
        }
        if m.uid() != self.uid {
            return Err(Walk::Refused(format!("{} is owned by uid {}, not {}", path.display(), m.uid(), self.uid)));
        }
        // Official Kubernetes packages (e.g. Debian/Ubuntu `kubernetes-cni`)
        // install `/etc/cni` as `0775 root:root`; group-write on `root:root`
        // grants write access only to root, whereas world-write or non-root
        // group-write would let unprivileged users tamper with CNI plugins.
        let group_writable_non_root = (m.mode() & 0o020 != 0) && !(self.uid == 0 && m.gid() == 0);
        if (m.mode() & 0o002 != 0) || group_writable_non_root {
            return Err(Walk::Refused(format!("{} is writable by group or others (mode {:o})", path.display(), m.mode() & 0o7777)));
        }
        Ok(())
    }
}

/// Why a path could not be resolved.
#[derive(Debug, PartialEq)]
pub enum Walk {
    /// Some part of it does not exist.
    Missing,
    /// It may not be trusted, and why.
    Refused(String),
}

/// The real path of `path`, checked on the way down.
pub fn resolve(path: &Path, trust: &Trust) -> Result<PathBuf, Walk> {
    if !path.is_absolute() {
        return Err(Walk::Refused(format!("{}: not an absolute path", path.display())));
    }
    let lstat = |p: &Path| match fs::symlink_metadata(p) {
        Ok(m) => Ok(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Walk::Missing),
        Err(e) => Err(Walk::Refused(format!("{}: {e}", p.display()))),
    };
    let mut at = PathBuf::from("/");
    trust.check(&at, &lstat(&at)?)?;
    // The parts still to walk, the next one last.
    let mut todo: Vec<OsString> = Vec::new();
    let push = |todo: &mut Vec<OsString>, p: &Path| {
        todo.extend(p.components().rev().filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        }))
    };
    push(&mut todo, path);
    let mut links = 0;
    while let Some(part) = todo.pop() {
        if part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&part);
        let m = lstat(&next)?;
        if m.file_type().is_symlink() {
            links += 1;
            if links > 40 {
                return Err(Walk::Refused(format!("{}: too many symlinks", path.display())));
            }
            let target = fs::read_link(&next).map_err(|e| Walk::Refused(format!("{}: {e}", next.display())))?;
            if target.is_absolute() {
                at = PathBuf::from("/");
            }
            push(&mut todo, &target);
            continue;
        }
        trust.check(&next, &m)?;
        if !todo.is_empty() && !m.is_dir() {
            return Err(Walk::Missing);
        }
        at = next;
    }
    Ok(at)
}

/// A plugin binary, checked, and open: what runs is this descriptor.
#[derive(Debug)]
pub struct Plugin {
    /// Its `type`, which is also its `arg0`: a multi-call binary (k3s's
    /// `cni`) dispatches on it.
    pub kind: String,
    /// Its real path.
    pub path: PathBuf,
    /// What 4b-1's runner executes.
    #[allow(dead_code)]
    pub file: fs::File,
}

/// The binary of a plugin `type`: the first bin dir that has it, as libcni's
/// `FindInPath`. A bin dir that is missing is passed over; one that may not
/// be trusted stops the search.
pub fn find_plugin(kind: &str, bin_dirs: &[PathBuf], trust: &Trust) -> Result<Plugin, String> {
    for dir in bin_dirs {
        let path = match resolve(&dir.join(kind), trust) {
            Ok(p) => p,
            Err(Walk::Missing) => continue,
            Err(Walk::Refused(why)) => return Err(format!("plugin {kind:?}: {why}")),
        };
        let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path).map_err(|e| format!("plugin {kind:?}: {}: {e}", path.display()))?;
        let m = file.metadata().map_err(|e| format!("plugin {kind:?}: {}: {e}", path.display()))?;
        if !m.is_file() {
            return Err(format!("plugin {kind:?}: {} is not a file", path.display()));
        }
        trust.check(&path, &m).map_err(|w| match w {
            Walk::Refused(why) => format!("plugin {kind:?}: {why}"),
            Walk::Missing => format!("plugin {kind:?}: {} is gone", path.display()),
        })?;
        return Ok(Plugin { kind: kind.to_owned(), path, file });
    }
    let dirs: Vec<String> = bin_dirs.iter().map(|d| d.display().to_string()).collect();
    Err(format!("plugin {kind:?} is not in {}", dirs.join(":")))
}

/// A conf dir file Kiri may read, and what says it changed.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub path: PathBuf,
    /// Inode, mtime and size: a rewrite in place changes the file, not the
    /// directory.
    stamp: (u64, i64, i64, u64),
}

/// The conf dir's candidates, in name order (byte order, as go-cni sorts).
/// Directories and other non-files are left out.
pub fn list(dir: &Path) -> std::io::Result<Vec<Entry>> {
    let mut names: Vec<OsString> = Vec::new();
    for e in fs::read_dir(dir)? {
        let name = e?.file_name();
        if EXTENSIONS.iter().any(|x| name.as_bytes().ends_with(x.as_bytes())) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names
        .into_iter()
        .filter_map(|n| {
            let path = dir.join(n);
            let m = fs::metadata(&path).ok().filter(fs::Metadata::is_file)?;
            Some(Entry { path, stamp: (m.ino(), m.mtime(), m.mtime_nsec(), m.size()) })
        })
        .collect())
}

/// One plugin of a network, as written.
#[derive(Debug, PartialEq)]
pub struct PluginConf {
    pub kind: String,
    pub conf: Value,
}

/// The network a conf dir names.
#[derive(Debug, PartialEq)]
pub struct NetConfList {
    pub file: PathBuf,
    pub name: String,
    /// The version Kiri speaks to it: the highest of `cniVersion` and
    /// `cniVersions` that Kiri knows.
    pub version: &'static str,
    pub disable_check: bool,
    pub disable_gc: bool,
    pub plugins: Vec<PluginConf>,
    /// The file as it was read.
    pub bytes: Vec<u8>,
}

/// The network of the first entry that parses, held to Kiri's rules. `dir`
/// only names the conf dir in the message when none parses. Each file is
/// read through a checked descriptor: one Kiri may not trust refuses the
/// network, as a winner that breaks a rule does, and is never passed over.
pub fn choose(dir: &Path, entries: &[Entry], trust: &Trust) -> Result<NetConfList, String> {
    let mut skipped = Vec::new();
    for e in entries {
        let bytes = match read_checked(&e.path, trust) {
            Ok(b) => b,
            Err(Walk::Missing) => continue,
            Err(Walk::Refused(why)) => return Err(why),
        };
        match parse(&e.path, bytes) {
            Ok(net) => return check(net),
            Err(why) => skipped.push(format!("{}: {why}", e.path.display())),
        }
    }
    match skipped.is_empty() {
        true => Err(format!("no network config in {}", dir.display())),
        false => Err(format!("no network config in {} parses ({})", dir.display(), skipped.join("; "))),
    }
}

/// A conf file's bytes, read from the descriptor that was checked.
fn read_checked(path: &Path, trust: &Trust) -> Result<Vec<u8>, Walk> {
    use std::io::Read;
    let real = resolve(path, trust)?;
    let refused = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => Walk::Missing,
        _ => Walk::Refused(format!("{}: {e}", real.display())),
    };
    let mut file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&real).map_err(refused)?;
    let m = file.metadata().map_err(refused)?;
    if !m.is_file() {
        return Err(Walk::Missing);
    }
    trust.check(&real, &m)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(refused)?;
    Ok(bytes)
}

/// Parse and validate CNI config bytes (auto-detecting `.conflist` vs single `.conf`
/// when `file` has no `.conflist` extension, such as a cached conflist).
pub fn parse_bytes(file: &Path, bytes: Vec<u8>) -> Result<NetConfList, String> {
    let eff = if !file.as_os_str().as_bytes().ends_with(b".conflist")
        && serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| v.as_object().map(|o| o.contains_key("plugins"))) == Some(true)
    {
        PathBuf::from("cached.conflist")
    } else {
        file.to_owned()
    };
    parse(&eff, bytes).and_then(check)
}

/// A file as libcni reads it: `ConfListFromBytes`, or for a single plugin
/// `ConfFromBytes` then `ConfListFromConf`. The version is left to `check`.
fn parse(file: &Path, bytes: Vec<u8>) -> Result<(NetConfList, Option<String>, Vec<String>), String> {
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("not JSON: {e}"))?;
    let top = v.as_object().ok_or("not a JSON object")?;
    let list = file.as_os_str().as_bytes().ends_with(b".conflist");
    let name = top.get("name").ok_or("no \"name\"")?.as_str().filter(|n| !n.is_empty()).ok_or("\"name\" is not a name")?;
    let version = match top.get("cniVersion") {
        None => None,
        Some(v) => Some(v.as_str().ok_or("\"cniVersion\" is not a string")?.to_owned()),
    };
    let (mut versions, mut disable_check, mut disable_gc, mut plugins) = (Vec::new(), false, false, vec![&v]);
    if list {
        if let Some(vs) = top.get("cniVersions") {
            for v in vs.as_array().ok_or("\"cniVersions\" is not a list")? {
                versions.push(v.as_str().ok_or("\"cniVersions\" holds a non-string")?.to_owned());
            }
        }
        disable_check = flag(top, "disableCheck")?;
        disable_gc = flag(top, "disableGC")?;
        plugins = top.get("plugins").ok_or("no \"plugins\"")?.as_array().ok_or("\"plugins\" is not a list")?.iter().collect();
    }
    if plugins.is_empty() {
        return Err("no plugins".into());
    }
    let plugins = plugins
        .into_iter()
        .map(|p| match p.get("type").map(Value::as_str) {
            Some(Some(t)) if !t.is_empty() => Ok(PluginConf { kind: t.to_owned(), conf: p.clone() }),
            _ => Err("a plugin has no \"type\""),
        })
        .collect::<Result<_, _>>()?;
    let net = NetConfList { file: file.to_owned(), name: name.to_owned(), version: "", disable_check, disable_gc, plugins, bytes };
    Ok((net, version, versions))
}

/// `disableCheck` and `disableGC`: a bool, or "true"/"false" in any case,
/// as libcni takes them.
fn flag(top: &Map<String, Value>, key: &str) -> Result<bool, String> {
    match top.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => Ok(true),
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => Ok(false),
        Some(v) => Err(format!("{key:?} is {v}, not true or false")),
    }
}

/// Kiri's rules for the network that won.
fn check((mut net, version, versions): (NetConfList, Option<String>, Vec<String>)) -> Result<NetConfList, String> {
    let at = net.file.display().to_string();
    let known = |v: &&str| version.as_deref() == Some(*v) || versions.iter().any(|w| w == v);
    net.version = VERSIONS.iter().rev().copied().find(known).ok_or_else(|| {
        let asked: Vec<&str> = version.iter().chain(&versions).map(String::as_str).collect();
        format!("{at}: no CNI version Kiri speaks (it asks for {}; Kiri speaks {})", if asked.is_empty() { "none".into() } else { asked.join(", ") }, VERSIONS.join(", "))
    })?;
    if let Some(p) = net.plugins.iter().find(|p| !plain(&p.kind)) {
        return Err(format!("{at}: plugin type {:?} is not a plain name", p.kind));
    }
    Ok(net)
}

/// `^[A-Za-z0-9][A-Za-z0-9_.-]*$`: a name in a bin dir, never a path.
fn plain(kind: &str) -> bool {
    kind.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(name: &str, text: &str) -> Result<NetConfList, String> {
        parse(Path::new(name), text.as_bytes().to_vec()).and_then(check)
    }

    #[test]
    fn highest_known_version_of_both_keys() {
        let n = net("a.conflist", r#"{"name":"n","cniVersion":"0.4.0","cniVersions":["1.0.0","0.3.1","9.9.9"],"plugins":[{"type":"bridge"}]}"#).unwrap();
        assert_eq!(n.version, "1.0.0");
        let n = net("a.conflist", r#"{"name":"n","cniVersion":"1.1.0","cniVersions":["0.3.0"],"plugins":[{"type":"bridge"}]}"#).unwrap();
        assert_eq!(n.version, "1.1.0");
        let e = net("a.conflist", r#"{"name":"n","cniVersion":"0.2.0","plugins":[{"type":"bridge"}]}"#).unwrap_err();
        assert!(e.contains("no CNI version Kiri speaks") && e.contains("0.2.0"), "{e}");
        let e = net("a.conflist", r#"{"name":"n","plugins":[{"type":"bridge"}]}"#).unwrap_err();
        assert!(e.contains("asks for none"), "{e}");
    }

    #[test]
    fn single_plugin_is_wrapped() {
        for f in ["10-bridge.conf", "10-bridge.json"] {
            let n = net(f, r#"{"cniVersion":"0.4.0","name":"mynet","type":"bridge","ipam":{"type":"host-local"}}"#).unwrap();
            assert_eq!((n.name.as_str(), n.version, n.plugins.len(), n.plugins[0].kind.as_str()), ("mynet", "0.4.0", 1, "bridge"));
            assert_eq!(n.plugins[0].conf["ipam"]["type"], "host-local");
        }
        // A conflist in a .conf file has no type: it does not parse, as in libcni.
        assert!(parse(Path::new("x.conf"), br#"{"name":"n","cniVersion":"1.0.0","plugins":[{"type":"bridge"}]}"#.to_vec()).is_err());
    }

    #[test]
    fn flags_as_libcni_reads_them() {
        let n = net("a.conflist", r#"{"name":"n","cniVersion":"1.1.0","disableCheck":"TRUE","disableGC":true,"plugins":[{"type":"bridge"}]}"#).unwrap();
        assert!(n.disable_check && n.disable_gc);
        assert!(net("a.conflist", r#"{"name":"n","cniVersion":"1.1.0","disableCheck":"yes","plugins":[{"type":"bridge"}]}"#).is_err());
    }

    #[test]
    fn what_does_not_parse() {
        for (f, text) in [
            ("a.conflist", "{"),
            ("a.conflist", "[]"),
            ("a.conflist", r#"{"cniVersion":"1.0.0","plugins":[{"type":"bridge"}]}"#),
            ("a.conflist", r#"{"name":"n","cniVersion":"1.0.0"}"#),
            ("a.conflist", r#"{"name":"n","cniVersion":"1.0.0","plugins":[]}"#),
            ("a.conflist", r#"{"name":"n","cniVersion":"1.0.0","plugins":[{"type":""}]}"#),
            ("a.conflist", r#"{"name":"n","cniVersion":1,"plugins":[{"type":"bridge"}]}"#),
        ] {
            assert!(parse(Path::new(f), text.as_bytes().to_vec()).is_err(), "{text}");
        }
    }

    #[test]
    fn plugin_types_are_plain_names() {
        for good in ["bridge", "host-local", "cilium-cni", "calico_ipam", "a.b", "0"] {
            assert!(plain(good), "{good}");
        }
        for bad in ["../x", "x/y", "/bin/sh", ".hidden", "-x", "_x", "a b", "a\0b", ""] {
            assert!(!plain(bad), "{bad}");
        }
    }
}

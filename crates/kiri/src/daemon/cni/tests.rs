//! The design's fixtures (piece 4a), each a small tree under a temp dir,
//! trusted for the test's own uid from that dir down.

use super::*;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Node {
    root: PathBuf,
}

impl Node {
    fn new(tag: &str) -> Node {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!("kiri-cni-{tag}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        Node { root: fs::canonicalize(&root).unwrap() }
    }

    fn dir(&self, rel: &str) -> PathBuf {
        let mut at = self.root.clone();
        for part in rel.split('/') {
            at.push(part);
            if !at.exists() {
                fs::create_dir(&at).unwrap();
                fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        at
    }

    fn file(&self, rel: &str, text: &str, mode: u32) -> PathBuf {
        let p = self.root.join(rel);
        self.dir(p.parent().unwrap().strip_prefix(&self.root).unwrap().to_str().unwrap());
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn bins(&self, rel: &str, names: &[&str]) {
        for n in names {
            self.file(&format!("{rel}/{n}"), "#!/bin/sh\n", 0o755);
        }
    }

    fn cni(&self, conf: &str, bins: &[&str]) -> Cni {
        let settings = Settings { conf_dir: self.root.join(conf), bin_dirs: bins.iter().map(|b| self.root.join(b)).collect() };
        Cni::new(settings, Trust::below(&self.root, unsafe { libc::geteuid() }))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn kinds(n: &Network) -> Vec<&str> {
    n.plugins.iter().map(|p| p.kind.as_str()).collect()
}

const FLANNEL: &str = r#"{"name":"cbr0","cniVersion":"1.0.0","plugins":[{"type":"flannel","delegate":{"hairpinMode":true,"forceAddress":true,"isDefaultGateway":true}},{"type":"portmap","capabilities":{"portMappings":true}},{"type":"bandwidth","capabilities":{"bandwidth":true}}]}"#;
const CALICO: &str = r#"{"name":"k8s-pod-network","cniVersion":"0.3.1","plugins":[{"type":"calico","datastore_type":"kubernetes","ipam":{"type":"calico-ipam"},"kubernetes":{"kubeconfig":"/etc/cni/net.d/calico-kubeconfig"}},{"type":"bandwidth","capabilities":{"bandwidth":true}},{"type":"portmap","snat":true,"capabilities":{"portMappings":true}}]}"#;
const CILIUM: &str = r#"{"cniVersion":"0.3.1","name":"cilium","plugins":[{"type":"cilium-cni","enable-debug":false,"log-file":"/var/run/cilium/cilium-cni.log"}]}"#;

#[test]
fn k3s_flannel_through_symlinks() {
    let n = Node::new("k3s");
    let data = "var/lib/rancher/k3s/data";
    n.file(&format!("{data}/abc123/bin/cni"), "#!/bin/sh\n", 0o755);
    for p in ["flannel", "portmap", "bandwidth", "bridge", "host-local"] {
        symlink("cni", n.root.join(format!("{data}/abc123/bin/{p}"))).unwrap();
    }
    symlink("abc123", n.root.join(format!("{data}/current"))).unwrap();
    n.file("var/lib/rancher/k3s/agent/etc/cni/net.d/10-flannel.conflist", FLANNEL, 0o644);
    let cni = n.cni("var/lib/rancher/k3s/agent/etc/cni/net.d", &[&format!("{data}/current/bin")]);
    let net = cni.network().unwrap();
    assert_eq!((net.conf.name.as_str(), net.conf.version), ("cbr0", "1.0.0"));
    assert_eq!(kinds(&net), ["flannel", "portmap", "bandwidth"]);
    // Each is k3s's one binary, run as itself: arg0 is the type.
    assert!(net.plugins.iter().all(|p| p.path == n.root.join(format!("{data}/abc123/bin/cni"))), "{:?}", net.plugins);
}

#[test]
fn calico() {
    let n = Node::new("calico");
    n.file("etc/cni/net.d/10-calico.conflist", CALICO, 0o644);
    n.file("etc/cni/net.d/calico-kubeconfig", "apiVersion: v1\n", 0o600);
    n.bins("opt/cni/bin", &["calico", "calico-ipam", "bandwidth", "portmap"]);
    let net = n.cni("etc/cni/net.d", &["opt/cni/bin"]).network().unwrap();
    assert_eq!((net.conf.name.as_str(), net.conf.version), ("k8s-pod-network", "0.3.1"));
    assert_eq!(kinds(&net), ["calico", "bandwidth", "portmap"]);
}

#[test]
fn cilium_0_3_1_and_its_backups() {
    let n = Node::new("cilium");
    n.file("etc/cni/net.d/05-cilium.conflist", CILIUM, 0o644);
    // Cilium renames the configs it replaces; they sort first here and are
    // still never read.
    n.file("etc/cni/net.d/00-calico.conflist.cilium_bak", CALICO, 0o644);
    n.bins("opt/cni/bin", &["cilium-cni"]);
    let cni = n.cni("etc/cni/net.d", &["opt/cni/bin"]);
    let net = cni.network().unwrap();
    assert_eq!((net.conf.name.as_str(), net.conf.version, kinds(&net)), ("cilium", "0.3.1", vec!["cilium-cni"]));

    fs::remove_file(n.root.join("etc/cni/net.d/05-cilium.conflist")).unwrap();
    let e = cni.network().unwrap_err();
    assert!(e.starts_with("no network config in "), "{e}");
}

#[test]
fn a_path_as_type_is_refused_without_falling_through() {
    let n = Node::new("dotdot");
    n.file("etc/cni/net.d/10-evil.conflist", r#"{"name":"n","cniVersion":"1.0.0","plugins":[{"type":"../x"}]}"#, 0o644);
    n.file("etc/cni/net.d/20-calico.conflist", CALICO, 0o644);
    n.bins("opt/cni/bin", &["calico", "bandwidth", "portmap"]);
    n.bins("opt/cni", &["x"]);
    let e = n.cni("etc/cni/net.d", &["opt/cni/bin"]).network().unwrap_err();
    assert!(e.contains("10-evil.conflist") && e.contains("\"../x\" is not a plain name"), "{e}");
}

#[test]
fn a_group_writable_conf_dir_is_refused() {
    let n = Node::new("gw");
    let dir = n.dir("etc/cni/net.d");
    n.file("etc/cni/net.d/10-calico.conflist", CALICO, 0o644);
    n.bins("opt/cni/bin", &["calico", "bandwidth", "portmap"]);
    let cni = n.cni("etc/cni/net.d", &["opt/cni/bin"]);
    assert!(cni.network().is_ok());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
    let e = cni.network().unwrap_err();
    assert!(e.contains("net.d is writable by group or others"), "{e}");
    // A parent of it counts too, and so does one reached through a symlink.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(n.root.join("etc/cni"), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(cni.network().unwrap_err().contains("cni is writable"));
    fs::set_permissions(n.root.join("etc/cni"), fs::Permissions::from_mode(0o755)).unwrap();
    let wide = n.dir("wide");
    fs::set_permissions(&wide, fs::Permissions::from_mode(0o757)).unwrap();
    fs::rename(&dir, wide.join("net.d")).unwrap();
    symlink("../../wide/net.d", &dir).unwrap();
    assert!(cni.network().unwrap_err().contains("wide is writable"));
}

#[test]
fn a_writable_conflist_or_binary_is_refused() {
    let n = Node::new("gwfile");
    let conf = n.file("etc/cni/net.d/10-calico.conflist", CALICO, 0o664);
    n.file("etc/cni/net.d/20-cilium.conflist", CILIUM, 0o644);
    n.bins("opt/cni/bin", &["calico", "bandwidth", "portmap", "cilium-cni"]);
    let cni = n.cni("etc/cni/net.d", &["opt/cni/bin"]);
    let e = cni.network().unwrap_err();
    assert!(e.contains("10-calico.conflist is writable"), "{e}");
    fs::set_permissions(&conf, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(n.root.join("opt/cni/bin/portmap"), fs::Permissions::from_mode(0o775)).unwrap();
    let e = cni.network().unwrap_err();
    assert!(e.contains("plugin \"portmap\"") && e.contains("writable"), "{e}");
}

#[test]
fn an_in_place_rewrite_is_seen() {
    let n = Node::new("rewrite");
    let conf = n.file("etc/cni/net.d/10-net.conflist", &CALICO.replace("k8s-pod-network", "aaaaaaaaaaaaaaa"), 0o644);
    n.bins("opt/cni/bin", &["calico", "bandwidth", "portmap"]);
    let cni = n.cni("etc/cni/net.d", &["opt/cni/bin"]);
    assert_eq!(cni.network().unwrap().conf.name, "aaaaaaaaaaaaaaa");
    let inode = |p: &Path| std::os::unix::fs::MetadataExt::ino(&fs::metadata(p).unwrap());
    let before = inode(&conf);
    // Same file, same size, new bytes; the directory itself is untouched.
    let f = fs::OpenOptions::new().write(true).open(&conf).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&f, CALICO.replace("k8s-pod-network", "bbbbbbbbbbbbbbb").as_bytes(), 0).unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5)).unwrap();
    drop(f);
    assert_eq!(inode(&conf), before);
    assert_eq!(cni.network().unwrap().conf.name, "bbbbbbbbbbbbbbb");
}

#[test]
fn a_missing_binary_is_not_ready_and_never_falls_through() {
    let n = Node::new("missing");
    n.file("etc/cni/net.d/05-cilium.conflist", CILIUM, 0o644);
    n.file("etc/cni/net.d/10-calico.conflist", CALICO, 0o644);
    n.bins("opt/cni/bin", &["calico", "bandwidth", "portmap"]);
    n.dir("usr/libexec/cni");
    let cni = n.cni("etc/cni/net.d", &["opt/cni/bin", "usr/libexec/cni", "gone"]);
    let e = cni.network().unwrap_err();
    assert!(e.contains("05-cilium.conflist") && e.contains("plugin \"cilium-cni\" is not in"), "{e}");
    // The CNI finishes copying: the next check picks it up, the conflist
    // unchanged.
    n.bins("usr/libexec/cni", &["cilium-cni"]);
    let net = cni.network().unwrap();
    assert_eq!(net.conf.name, "cilium");
    assert_eq!(net.plugins[0].path, n.root.join("usr/libexec/cni/cilium-cni"));
}

#[test]
fn what_does_not_parse_is_passed_over() {
    let n = Node::new("parse");
    n.file("etc/cni/net.d/00-half.conflist", "{\"name\":", 0o644);
    n.file("etc/cni/net.d/01-list-in-a.conf", CALICO, 0o644);
    n.file("etc/cni/net.d/02-bridge.json", r#"{"cniVersion":"0.4.0","name":"mynet","type":"bridge","ipam":{"type":"host-local"}}"#, 0o644);
    n.dir("etc/cni/net.d/03-dir.conf");
    n.bins("opt/cni/bin", &["bridge"]);
    let net = n.cni("etc/cni/net.d", &["opt/cni/bin"]).network().unwrap();
    assert_eq!((net.conf.name.as_str(), net.conf.version, kinds(&net)), ("mynet", "0.4.0", vec!["bridge"]));
}

#[test]
fn no_conf_dir_or_none_in_it_is_not_ready() {
    let n = Node::new("none");
    let cni = n.cni("etc/cni/net.d", &["opt/cni/bin"]);
    assert!(cni.network().unwrap_err().contains("does not exist"));
    n.dir("etc/cni/net.d");
    assert!(cni.network().unwrap_err().starts_with("no network config in "));
}

#[test]
fn settings_env_then_toml_then_defaults() {
    let none = |_: &str| None;
    assert_eq!(Settings::new(none, None, None), Settings { conf_dir: "/etc/cni/net.d".into(), bin_dirs: vec!["/opt/cni/bin".into()] });
    let s = Settings::new(none, Some("/var/lib/rancher/k3s/agent/etc/cni/net.d"), Some("/var/lib/rancher/k3s/data/current/bin:/opt/cni/bin"));
    assert_eq!(s.bin_dirs, [PathBuf::from("/var/lib/rancher/k3s/data/current/bin"), PathBuf::from("/opt/cni/bin")]);
    let env = |k: &str| (k == "KIRI_CNI_BIN_DIRS").then(|| "/a::/b".to_owned());
    let s = Settings::new(env, Some("/c"), Some("/d"));
    assert_eq!((s.conf_dir, s.bin_dirs), (PathBuf::from("/c"), vec![PathBuf::from("/a"), PathBuf::from("/b")]));
}

#[test]
fn cri_toml_names_the_dirs() {
    let toml = crate::node::CriToml::parse("node = true\ncni_conf_dir = \"/var/lib/rancher/k3s/agent/etc/cni/net.d\"\ncni_bin_dirs = '/var/lib/rancher/k3s/data/current/bin'\n").unwrap();
    let s = Settings::new(|_| None, toml.string("cni_conf_dir"), toml.string("cni_bin_dirs"));
    assert_eq!((s.conf_dir, s.bin_dirs), (PathBuf::from("/var/lib/rancher/k3s/agent/etc/cni/net.d"), vec![PathBuf::from("/var/lib/rancher/k3s/data/current/bin")]));
}

//! CNI and pod-file restart cleanup, periodic CNI 1.1.0 `GC`, and `STATUS`
//! polling (Pieces 4e-1 & 4e-2, design.md Q2 / N6 / N11 / m1).
//!
//! Responsibilities:
//! - Startup cleanup after adoption:
//!   1. `CREATING` pods: kill verified in-flight CNI process group (`pgid` +
//!      `starttime`), run CNI `DEL`, unpin netns, stop keeper, remove pod roots,
//!      and drop the aborted `PodRec`.
//!   2. Orphan CNI cache files (pod record gone): run `DEL` (with empty
//!      `CNI_NETNS` when the pin is gone) and delete the cache file on success.
//!   3. Orphan `/var/lib/kiri/pods/<pod-id>` trees: unmount and remove any
//!      64-hex directory not owned by a known or pending pod.
//!   4. Stale `/run/netns/kiri-<pod-id>` nsfs pins: unpin via live keeper or
//!      directly on the host for any pin with no live (`ready`/`creating`) or
//!      pending pod.
//! - Periodic CNI 1.1.0 `GC` (every 10 minutes after adoption + startup cleanup)
//!   passing only live, not-yet-stopped sandboxes (plus pending pods) in
//!   `cni.dev/valid-attachments`.
//! - Background CNI 1.1.0 `STATUS` polling (every 10 seconds), feeding
//!   `NetworkReady = false` when a plugin exits 50 or 51.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use kiri_proto::is_valid_pod_id;
use serde_json::Value;

use super::cache;
use super::exec::PodArgs;
use super::verbs::{self, GcAttachment, StatusResult, VerbError};
use super::Cni;
use crate::daemon::containerd::Ctx;
use crate::daemon::cri::store::Store;
use crate::daemon::keepers::Keepers;

pub const STATUS_POLL_INTERVAL: Duration = Duration::from_secs(10);
pub const GC_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Kills process group `-pgid` with `SIGKILL` only if `/proc/<pgid>/stat`
/// still reports `expected_starttime`, preventing PID reuse kills (design.md Q2).
pub fn kill_verified_pgid(pgid: u32, expected_starttime: u64) -> bool {
    if pgid <= 1 || expected_starttime == 0 {
        return false;
    }
    if crate::daemon::keepers::proc_starttime(pgid) != Some(expected_starttime) {
        return false;
    }
    // SAFETY: valid negative pgid > 1 verified by starttime.
    let rc = unsafe { libc::kill(-(pgid as libc::pid_t), libc::SIGKILL) };
    if rc != 0 {
        return false;
    }
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if crate::daemon::keepers::proc_starttime(pgid) != Some(expected_starttime) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// Cleans up pods left in `CREATING` state by an interrupted `RunPodSandbox`
/// (e.g. daemon crash mid-CNI `ADD`, Piece 4e-1).
///
/// When `only_ids` is `Some(ids)`, only cleans up pods present in that startup
/// snapshot so a brand-new `RunPodSandbox` arriving concurrently right after
/// adoption is never torn down mid-CNI-ADD.
#[allow(dead_code)]
pub fn cleanup_creating_pods(ctx: &Ctx) -> usize {
    cleanup_creating_pods_in(ctx, None)
}

pub fn cleanup_creating_pods_in(ctx: &Ctx, only_ids: Option<&HashSet<String>>) -> usize {
    let creating: Vec<_> = ctx
        .cri
        .store()
        .lock()
        .pods
        .values()
        .filter(|p| p.creating && only_ids.is_none_or(|ids| ids.contains(&p.id)))
        .cloned()
        .collect();
    let mut cleaned = 0;
    for pod in creating {
        if pod.cni_pgid > 0 && pod.cni_pgid_starttime > 0 {
            let _ = kill_verified_pgid(pod.cni_pgid, pod.cni_pgid_starttime);
        }
        let pin_path = if !pod.netns_path.is_empty() {
            pod.netns_path.clone()
        } else {
            crate::daemon::netns::pod_pin_path(&pod.id).to_string_lossy().into_owned()
        };
        if !pod.host_network() {
            if let Some(cni) = ctx.cri.cni() {
                let cni_args = PodArgs {
                    namespace: pod.namespace.clone(),
                    name: pod.name.clone(),
                    container_id: pod.id.clone(),
                    uid: pod.uid.clone(),
                }
                .to_cni_args();
                match cni.del_pod(&pod.id, &pin_path, &cni_args, &Value::Null) {
                    Ok(()) => {
                        let _ = cni.remove_cache(&pod.id);
                    }
                    Err(e) => {
                        crate::diag::warn!(
                            "CNI DEL for interrupted CREATING pod failed; keeping cache for retry",
                            pod = pod.id.as_str(),
                            err = e.to_string()
                        );
                    }
                }
            }
            if let Some(klink) = ctx.keepers.link(&pod.id) {
                let _ = klink.netns_unpin(Duration::from_secs(5));
            }
            let _ = crate::daemon::netns::unpin_verified(Path::new(&pin_path));
        }
        let _ = ctx.keepers.stop_for_pod(&ctx.engine, &pod.id);
        ctx.keepers.remove_pod_roots(&pod.id);
        ctx.cgroups.unregister(&pod.id);
        let _ = ctx.cri.store().mutate(|recs| {
            recs.pods.remove(&pod.id);
            Ok(())
        });
        cleaned += 1;
    }
    cleaned
}

/// Runs CNI `DEL` for every cache entry whose pod record no longer exists
/// (and is not pending adoption), removing the cache entry only after `DEL`
/// succeeds (Piece 4e-1, design.md Q2 m1).
pub fn cleanup_orphan_caches(cni: &Cni, store: &Store, pending_pods: &HashSet<String>) -> usize {
    let cached_ids = match cache::list_pod_ids(cni.cache_dir()) {
        Ok(ids) => ids,
        Err(_) => return 0,
    };
    let known: HashSet<String> = {
        let r = store.lock();
        r.pods.keys().cloned().collect()
    };
    let mut cleaned = 0;
    for pod_id in cached_ids {
        if known.contains(&pod_id) || pending_pods.contains(&pod_id) {
            continue;
        }
        // Re-check store immediately before DEL in case a concurrent RunPodSandbox
        // created this pod after `list_pod_ids` began.
        if store.lock().pods.contains_key(&pod_id) {
            continue;
        }
        match cni.del_pod(&pod_id, "", "", &Value::Null) {
            Ok(()) => {
                let _ = cni.remove_cache(&pod_id);
                cleaned += 1;
            }
            Err(e) => {
                crate::diag::warn!(
                    "orphan CNI cache DEL failed; keeping cache for retry",
                    pod = pod_id.as_str(),
                    err = e.to_string()
                );
            }
        }
    }
    cleaned
}

/// Unmounts and removes orphan `/var/lib/kiri/pods/<pod-id>` directories not
/// backed by any pod record, pending pod, or live keeper (Piece 4e-1, K13).
pub fn cleanup_orphan_pod_roots(
    pods_root: &Path,
    store: &Store,
    keepers: &Keepers,
    pending_pods: &HashSet<String>,
) -> usize {
    let rd = match std::fs::read_dir(pods_root) {
        Ok(rd) => rd,
        Err(_) => return 0,
    };
    let known: HashSet<String> = {
        let r = store.lock();
        r.pods.keys().cloned().collect()
    };
    let mut cleaned = 0;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(pod_id) = name.to_str() else { continue };
        if !is_valid_pod_id(pod_id) {
            continue;
        }
        if known.contains(pod_id) || pending_pods.contains(pod_id) || keepers.link(pod_id).is_some() {
            continue;
        }
        if store.lock().pods.contains_key(pod_id) || keepers.link(pod_id).is_some() {
            continue;
        }
        let pod_dir = entry.path();
        if let Ok(sub) = std::fs::read_dir(&pod_dir) {
            for child in sub.flatten() {
                crate::daemon::keepers::unmount_and_remove_tree(&child.path());
            }
        }
        let _ = std::fs::remove_dir_all(&pod_dir);
        cleaned += 1;
    }
    cleaned
}

/// Collects stale `kiri-<64-hex>` nsfs pins in `netns_dir` after adoption:
/// never touches pins belonging to live (`ready`), `creating`, or `pending`
/// pods (Piece 4e-1, design.md Q2 N11).
pub fn cleanup_stale_netns_pins(
    netns_dir: &Path,
    store: &Store,
    keepers: &Keepers,
    pending_pods: &HashSet<String>,
) -> usize {
    let rd = match std::fs::read_dir(netns_dir) {
        Ok(rd) => rd,
        Err(_) => return 0,
    };
    let protected: HashSet<String> = {
        let r = store.lock();
        r.pods
            .values()
            .filter(|p| p.ready || p.creating)
            .map(|p| p.id.clone())
            .collect()
    };
    let mut cleaned = 0;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(pod_id) = s.strip_prefix("kiri-") else { continue };
        if !is_valid_pod_id(pod_id) {
            continue;
        }
        if protected.contains(pod_id) || pending_pods.contains(pod_id) {
            continue;
        }
        // Double-check live store & keepers right before unpinning to avoid
        // racing a concurrent RunPodSandbox that pinned after `read_dir` began.
        if keepers.link(pod_id).is_some()
            || store.lock().pods.get(pod_id).is_some_and(|p| p.ready || p.creating)
        {
            continue;
        }
        let path = entry.path();
        if !crate::daemon::netns::is_verified_pin(&path) {
            continue;
        }
        if let Some(klink) = keepers.link(pod_id) {
            let _ = klink.netns_unpin(Duration::from_secs(5));
        }
        if crate::daemon::netns::unpin_verified(&path).is_ok() {
            cleaned += 1;
        }
    }
    cleaned
}

/// Computes `cni.dev/valid-attachments` for CNI 1.1.0 `GC`: ONLY live,
/// not-yet-stopped non-hostNetwork sandboxes in `cri.json`, plus any pods
/// currently pending adoption (never cache-only entries; design.md Q2 m1).
pub fn live_cni_attachments(store: &Store, pending_pods: &HashSet<String>) -> Vec<GcAttachment> {
    let mut ids: HashSet<String> = {
        let r = store.lock();
        r.pods
            .values()
            .filter(|p| (p.ready || p.creating) && !p.host_network())
            .map(|p| p.id.clone())
            .collect()
    };
    for p in pending_pods {
        ids.insert(p.clone());
    }
    let mut sorted: Vec<String> = ids.into_iter().collect();
    sorted.sort();
    sorted
        .into_iter()
        .map(|container_id| GcAttachment {
            container_id,
            ifname: verbs::DEFAULT_IFNAME.to_owned(),
        })
        .collect()
}

/// Runs orphan cache `DEL` followed by one CNI 1.1.0 `GC` cycle under the
/// exclusive network write lock (Piece 4e-2, m1).
pub fn run_cni_gc_once(
    cni: &Cni,
    store: &Store,
    pending_pods: &HashSet<String>,
) -> Result<usize, VerbError> {
    let orphans = cleanup_orphan_caches(cni, store, pending_pods);
    let net = match cni.network() {
        Ok(n) => n,
        Err(_) => return Ok(orphans),
    };
    let attachments = live_cni_attachments(store, pending_pods);
    cni.coord
        .with_gc(|| verbs::gc(&cni.runner, &net, &cni.settings.bin_dirs, &attachments))?;
    Ok(orphans)
}

/// Runs one CNI 1.1.0 `STATUS` check and updates `cni.status_error()` so CRI
/// `Status` reports `NetworkReady = false` on exit 50 / 51 (Piece 4e-2).
pub fn poll_status_once(cni: &Cni) {
    let net = match cni.network() {
        Ok(n) => n,
        Err(_) => {
            cni.set_status_error(None);
            return;
        }
    };
    match verbs::status(&cni.runner, &net, &cni.settings.bin_dirs) {
        Ok(StatusResult::Ready) => cni.set_status_error(None),
        Ok(StatusResult::NotReady { plugin, exit_code, reason }) => {
            let msg = if reason.is_empty() {
                format!("CNI plugin {plugin:?} STATUS not ready (exit {exit_code})")
            } else {
                format!("CNI plugin {plugin:?} STATUS not ready (exit {exit_code}): {reason}")
            };
            cni.set_status_error(Some(msg));
        }
        Err(e) => cni.set_status_error(Some(format!("CNI STATUS failed: {e}"))),
    }
}

/// Runs CNI `DEL` from every cached pod file (with empty `CNI_NETNS` when the
/// pin is gone) and removes each cache file whose `DEL` succeeds. Used by the
/// daemon-down node stop path (`kiri keeper stop`, design.md K12 / Piece 4e-1).
#[allow(dead_code)]
pub fn del_all_cached(cni: &Cni) -> Vec<(String, String)> {
    let mut errors = Vec::new();
    let ids = match cache::list_pod_ids(cni.cache_dir()) {
        Ok(ids) => ids,
        Err(e) => {
            errors.push(("*".into(), format!("list CNI cache: {e}")));
            return errors;
        }
    };
    for pod_id in ids {
        match cni.del_pod(&pod_id, "", "", &Value::Null) {
            Ok(()) => {
                let _ = cni.remove_cache(&pod_id);
            }
            Err(e) => errors.push((pod_id, e.to_string())),
        }
    }
    errors
}

/// Starts the background CNI `STATUS` poller (every 10 s) and startup +
/// periodic CNI `GC` worker (every 10 min after adoption) for a node-mode daemon.
pub fn start_background_tasks(ctx: &Arc<Ctx>) {
    let Some(cni) = ctx.cri.cni().cloned() else {
        return;
    };

    // 1. CNI 1.1.0 STATUS poller (every 10 s).
    let weak_cni = Arc::downgrade(&cni);
    let _ = std::thread::Builder::new()
        .name("kiri-cni-status".into())
        .spawn(move || {
            while let Some(cni) = weak_cni.upgrade() {
                poll_status_once(&cni);
                drop(cni);
                std::thread::sleep(STATUS_POLL_INTERVAL);
            }
        });

    // Snapshot any CREATING pods that existed at daemon startup (BEFORE gRPC
    // begins accepting new RunPodSandbox calls) so startup cleanup only ever
    // cleans up interrupted pods from a prior daemon instance.
    let startup_creating: HashSet<String> = ctx
        .cri
        .store()
        .lock()
        .pods
        .values()
        .filter(|p| p.creating)
        .map(|p| p.id.clone())
        .collect();

    // 2. Startup CREATING / orphan / stale-pin cleanup + 10-min CNI GC loop.
    let weak_ctx: Weak<Ctx> = Arc::downgrade(ctx);
    let _ = std::thread::Builder::new()
        .name("kiri-cni-gc".into())
        .spawn(move || {
            // Wait strictly until initial keeper adoption finishes (design.md Q2 / K3 / 4e-1 / 4e-2).
            if let Some(ctx) = weak_ctx.upgrade() {
                ctx.keepers.wait_adoption_ready();
                let pending = ctx.keepers.pending_pod_ids();
                if !startup_creating.is_empty() {
                    let _ = cleanup_creating_pods_in(&ctx, Some(&startup_creating));
                }
                let _ = cleanup_orphan_pod_roots(
                    &crate::daemon::keepers::pods_data_root(),
                    ctx.cri.store(),
                    &ctx.keepers,
                    &pending,
                );
                let _ = cleanup_stale_netns_pins(
                    Path::new(crate::daemon::netns::NETNS_DIR),
                    ctx.cri.store(),
                    &ctx.keepers,
                    &pending,
                );
                if let Some(cni) = ctx.cri.cni() {
                    if let Err(e) = run_cni_gc_once(cni, ctx.cri.store(), &pending) {
                        crate::diag::warn!("initial CNI GC failed", err = e.to_string());
                    }
                }
            } else {
                return;
            }
            loop {
                std::thread::sleep(GC_INTERVAL);
                let Some(ctx) = weak_ctx.upgrade() else { break };
                let pending = ctx.keepers.pending_pod_ids();
                if let Some(cni) = ctx.cri.cni() {
                    if let Err(e) = run_cni_gc_once(cni, ctx.cri.store(), &pending) {
                        crate::diag::warn!("periodic CNI GC failed", err = e.to_string());
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use crate::daemon::cni::cache::CacheEntry;
    use crate::daemon::cni::config::Trust;
    use crate::daemon::cni::Settings;
    use crate::daemon::cri::store::PodRec;

    fn mk_tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("kiri-cni-gc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn setup_fake_cni(dir: &Path) -> (Cni, PathBuf) {
        let conf_dir = dir.join("conf");
        let bin_dir = dir.join("bin");
        let cache_dir = dir.join("cache");
        let log_dir = dir.join("log");
        for d in [&conf_dir, &bin_dir, &cache_dir, &log_dir] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let script = format!(
            "#!/bin/sh\n\
             STDIN=$(cat)\n\
             printf '%s|%s|%s|%s\\n' \"$CNI_COMMAND\" \"$CNI_CONTAINERID\" \"$CNI_NETNS\" \"$STDIN\" >> {log}/cni.log\n\
             case \"$CNI_COMMAND\" in\n\
               STATUS)\n\
                 if [ -f {log}/status50 ]; then\n\
                   printf '{{\"cniVersion\":\"1.1.0\",\"code\":50,\"msg\":\"datapath down\"}}'\n\
                   exit 50\n\
                 fi\n\
                 exit 0 ;;\n\
               DEL|GC) exit 0 ;;\n\
               ADD) printf '{{\"cniVersion\":\"1.1.0\",\"interfaces\":[{{\"name\":\"eth0\"}}],\"ips\":[{{\"address\":\"10.42.0.5/24\",\"interface\":0}}]}}' ;;\n\
             esac\n",
            log = log_dir.display()
        );
        let plugin = bin_dir.join("fake");
        fs::write(&plugin, script).unwrap();
        fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();

        let conf = conf_dir.join("10-fake.conflist");
        fs::write(
            &conf,
            r#"{"cniVersion":"1.1.0","name":"fakenet","plugins":[{"type":"fake"}]}"#,
        )
        .unwrap();
        fs::set_permissions(&conf, fs::Permissions::from_mode(0o644)).unwrap();

        let uid = unsafe { libc::geteuid() };
        let trust = Trust::below(dir, uid);
        let settings = Settings { conf_dir, bin_dirs: vec![bin_dir] };
        (Cni::new(settings, trust).with_cache_dir(cache_dir), log_dir)
    }

    #[test]
    fn orphan_cache_del_and_gc_live_set_and_status_exit_50() {
        let dir = mk_tmp("4e");
        let (cni, log_dir) = setup_fake_cni(&dir);
        let store = Store::open(&dir.join("data"));

        let live_id = "1".repeat(64);
        let stopped_id = "2".repeat(64);
        let host_id = "3".repeat(64);
        let pending_id = "4".repeat(64);
        let orphan_id = "5".repeat(64);

        store
            .mutate(|r| {
                r.pods.insert(live_id.clone(), PodRec { id: live_id.clone(), ready: true, ..Default::default() });
                r.pods.insert(stopped_id.clone(), PodRec { id: stopped_id.clone(), ready: false, ..Default::default() });
                r.pods.insert(
                    host_id.clone(),
                    PodRec { id: host_id.clone(), ready: true, ns: [2, 0, 0], ..Default::default() },
                );
                Ok(())
            })
            .unwrap();

        let conf_bytes = r#"{"cniVersion":"1.1.0","name":"fakenet","plugins":[{"type":"fake"}]}"#;
        let sample_entry = |netns: &str| CacheEntry {
            network_name: "fakenet".into(),
            cni_version: "1.1.0".into(),
            config_bytes: conf_bytes.into(),
            cni_args: "IgnoreUnknown=1".into(),
            runtime_config: Value::Null,
            netns: netns.into(),
            raw_result: r#"{"cniVersion":"1.1.0","ips":[{"address":"10.42.0.5/24"}]}"#.into(),
        };
        cache::write(cni.cache_dir(), &orphan_id, &sample_entry("/run/netns/kiri-gone")).unwrap();
        cache::write(cni.cache_dir(), &stopped_id, &sample_entry("/run/netns/kiri-stopped")).unwrap();

        let mut pending = HashSet::new();
        pending.insert(pending_id.clone());

        // GC runs orphan DEL first (removing orphan cache, keeping stopped pod's cache for StopPodSandbox)
        // and passes ONLY live_id + pending_id to GC (never hostNetwork, stopped, or orphan).
        let orphans = run_cni_gc_once(&cni, &store, &pending).unwrap();
        assert_eq!(orphans, 1);
        assert!(!cni.has_cache(&orphan_id), "orphan cache must be removed after DEL");
        assert!(cni.has_cache(&stopped_id), "stopped pod cache must stay for StopPodSandbox");

        let log = fs::read_to_string(log_dir.join("cni.log")).unwrap();
        let del_line = log.lines().find(|l| l.starts_with(&format!("DEL|{orphan_id}|"))).expect("orphan DEL logged");
        assert!(del_line.starts_with(&format!("DEL|{orphan_id}||")), "missing netns must pass empty CNI_NETNS: {del_line}");
        let gc_line = log.lines().find(|l| l.starts_with("GC|")).expect("GC logged");
        assert!(gc_line.contains(&live_id), "live pod must be in valid-attachments: {gc_line}");
        assert!(gc_line.contains(&pending_id), "pending pod must be in valid-attachments: {gc_line}");
        assert!(!gc_line.contains(&stopped_id), "stopped pod must NOT be in valid-attachments: {gc_line}");
        assert!(!gc_line.contains(&host_id), "hostNetwork pod must NOT be in valid-attachments: {gc_line}");
        assert!(!gc_line.contains(&orphan_id), "orphan pod must NOT be in valid-attachments: {gc_line}");

        // STATUS exit 0 -> ready; exit 50 -> NetworkReady false reason.
        poll_status_once(&cni);
        assert!(cni.status_error().is_none());
        fs::write(log_dir.join("status50"), b"1").unwrap();
        poll_status_once(&cni);
        let err = cni.status_error().expect("exit 50 must set status_error");
        assert!(err.contains("50") && err.contains("datapath down"), "got: {err}");

        // Orphan pod roots cleanup removes unknown 64-hex dirs and leaves known/pending/non-hex alone.
        let pods_root = dir.join("pods");
        let orphan_root = pods_root.join(&orphan_id);
        let live_root = pods_root.join(&live_id);
        let pending_root = pods_root.join(&pending_id);
        let non_hex = pods_root.join("not-a-pod-id");
        for d in [&orphan_root, &live_root, &pending_root, &non_hex] {
            fs::create_dir_all(d).unwrap();
        }
        let keepers = Keepers::new(dir.join("keepers"));
        let removed = cleanup_orphan_pod_roots(&pods_root, &store, &keepers, &pending);
        assert_eq!(removed, 1);
        assert!(!orphan_root.exists());
        assert!(live_root.exists());
        assert!(pending_root.exists());
        assert!(non_hex.exists());

        // del_all_cached cleans remaining caches for daemon-down stop path.
        let errs = del_all_cached(&cni);
        assert!(errs.is_empty(), "del_all_cached errors: {errs:?}");
        assert!(!cni.has_cache(&stopped_id));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kill_verified_pgid_refuses_wrong_starttime_and_kills_matching_group() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        // Wrong starttime must refuse without killing anything.
        assert!(!kill_verified_pgid(std::process::id(), 1));

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        let st = crate::daemon::keepers::proc_starttime(pid).expect("child starttime");
        assert!(!kill_verified_pgid(pid, st.wrapping_add(1)), "mismatched starttime must not kill");
        assert!(kill_verified_pgid(pid, st), "matching starttime must kill process group");
        let status = child.wait().unwrap();
        assert!(!status.success());
    }
}

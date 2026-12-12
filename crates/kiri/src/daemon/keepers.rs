//! Daemon-side manager for per-pod keepers on Linux nodes (design.md K1/K3/K5/K6/K11/K13,
//! Pieces 3k-4, 3b-2b, 3o-3, 3c-2a..d, 3r-2, 3v-1, 3m).
//!
//! Responsibilities:
//! - Holds `/run/kiri-keeper/daemon.lock` (`flock(LOCK_EX)`) for the lifetime
//!   of a node-mode daemon so keepers authorize its `Attach` requests (R4).
//! - Validates exact `KEEPER_PROTOCOL` match across all live keepers at start
//!   (exiting 78 with drain instructions on mismatch, K11 / 3v-1).
//! - Connects to each pod keeper's `ctl.sock` and verifies the peer via
//!   `SO_PEERCRED` against the pod's `keeper` record (`pid`, `starttime`,
//!   `pod_id == dir_name`, uid) before sending `Attach` (p7).
//! - On daemon restart, walks `/run/kiri-keeper/`, attaches up to 16 live
//!   keepers in parallel (10 s `Hello` -> pending retried every 10 s), verifies
//!   inventories, rebuilds `Engine` owned containers and `tasks` entries, sends
//!   `Resume`, emits CRI `ContainerEvent`s for diffs, and cleans dead keepers.
//! - On `KeeperEvent::Closed`, probes keeper liveness: live keepers re-attach
//!   transparently (without marking containers exited); only proven-dead
//!   keepers trigger `cgroup.kill` through checked `procs/` entries, netns
//!   unpin, root unmount, and `EXITED 255`.
//! - Provides silent-keeper `cgroup.kill` fallback (`StopContainer`), 2-minute
//!   silent `NotReady` reporting, and 30 s checked-pidfd `SIGKILL` (`StopPodSandbox`).

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::{HashMap, HashSet};
    use std::fs::{DirBuilder, File, OpenOptions};
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex, Weak};
    use std::time::{Duration, Instant};

    use kiri_api_proto::runtime::v1 as pb;
    use kiri_proto::{
        DAEMON_LOCK_FILE, KEEPER_PROTOCOL, KEEPER_ROOT, KeeperInventoryEntry, KeeperProtocolMismatch,
        KeeperRecord, check_keeper_protocol, is_valid_pod_id,
    };
    use serde_json::{Value, json};

    use crate::daemon::containerd::{Ctx, tasks};
    use crate::daemon::cri::{self, NS, store};
    use crate::daemon::engine::Engine;
    use crate::daemon::keeperlink::{KeeperEvent, KeeperLink};
    use crate::daemon::vmlink::LinkId;

    const LOCK_FILE: &str = "lock";
    const RECORD_FILE: &str = "keeper";
    const CTL_SOCK_FILE: &str = "ctl.sock";
    const PROCS_DIR: &str = "procs";
    const MAX_RECORD_BYTES: usize = 16 * 1024;
    const CONNECT_IO_TIMEOUT: Duration = Duration::from_secs(10);
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
    const PENDING_RETRY_INTERVAL: Duration = Duration::from_secs(10);
    const SILENT_NOT_READY_AFTER: Duration = Duration::from_secs(120);
    const MAX_PARALLEL_ATTACH: usize = 16;

    /// Result of probing one `/run/kiri-keeper/<pod-id>` directory (design.md K3).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ProbeResult {
        Dead,
        Starting,
        Alive(KeeperRecord),
        StrayHolder { record: KeeperRecord },
    }

    #[derive(Debug)]
    struct KeeperEntry {
        link_id: LinkId,
        link: Arc<KeeperLink>,
        record: KeeperRecord,
        reconnects: u64,
        last_inventory: Vec<KeeperInventoryEntry>,
    }

    #[derive(Debug, Clone)]
    struct PendingKeeper {
        record: KeeperRecord,
        link_id: Option<LinkId>,
        first_seen: Instant,
    }

    #[derive(Debug, Default, Clone)]
    struct AdoptionMetrics {
        adopted: u64,
        killed: u64,
        mismatched: u64,
        reconnects: u64,
    }

    /// Per-daemon registry of active pod keeper connections, pending keepers,
    /// adoption synchronization, metrics, and `/run/kiri-keeper/daemon.lock`.
    #[derive(Debug)]
    pub struct Keepers {
        root: PathBuf,
        daemon_lock: Mutex<Option<File>>,
        entries: Mutex<HashMap<String, KeeperEntry>>,
        pending: Mutex<HashMap<String, PendingKeeper>>,
        adoption_ready: AtomicBool,
        adoption_cv: (Mutex<bool>, Condvar),
        metrics: Mutex<AdoptionMetrics>,
    }

    impl Default for Keepers {
        fn default() -> Self {
            Self::new(default_root())
        }
    }

    pub fn default_root() -> PathBuf {
        match std::env::var_os("KIRI_KEEPER_ROOT") {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => PathBuf::from(KEEPER_ROOT),
        }
    }

    impl Keepers {
        pub fn new(root: PathBuf) -> Self {
            Self {
                root,
                daemon_lock: Mutex::new(None),
                entries: Mutex::new(HashMap::new()),
                pending: Mutex::new(HashMap::new()),
                adoption_ready: AtomicBool::new(!crate::node::node_mode()),
                adoption_cv: (Mutex::new(!crate::node::node_mode()), Condvar::new()),
                metrics: Mutex::new(AdoptionMetrics::default()),
            }
        }

        #[allow(dead_code)]
        pub fn root(&self) -> &Path {
            &self.root
        }

        pub fn is_adoption_ready(&self) -> bool {
            self.adoption_ready.load(Ordering::Acquire)
        }

        /// Blocks until initial keeper adoption finishes (used by `cni::gc` so
        /// startup cleanup and CNI 1.1.0 GC run strictly after adoption).
        pub fn wait_adoption_ready(&self) {
            let (lock, cv) = &self.adoption_cv;
            let mut ready = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*ready {
                ready = cv.wait(ready).unwrap_or_else(|e| e.into_inner());
            }
        }

        fn mark_adoption_ready(&self) {
            self.adoption_ready.store(true, Ordering::Release);
            let (lock, cv) = &self.adoption_cv;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
        }

        /// Returns the set of pod IDs whose live keepers are currently pending
        /// attach/re-attach (protected from stale pin GC and included in CNI GC
        /// valid-attachments, design.md K3 / 4e-2).
        pub fn pending_pod_ids(&self) -> HashSet<String> {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .cloned()
                .collect()
        }

        /// True if `pod_id`'s keeper has been silent/pending for >= 2 minutes
        /// (design.md K6, Piece 3c-2d: makes `PodSandboxStatus` report NotReady).
        pub fn is_silent_for_not_ready(&self, pod_id: &str) -> bool {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(pod_id)
                .is_some_and(|p| p.first_seen.elapsed() >= SILENT_NOT_READY_AFTER)
        }

        /// Collects every layer digest reported by adopted keepers' inventories
        /// (design.md K2 / R1, Piece 3r-2).
        pub fn inventory_layers(&self) -> Vec<String> {
            let mut out = Vec::new();
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            for e in entries.values() {
                for item in &e.last_inventory {
                    out.extend(item.layers.iter().cloned());
                }
            }
            out
        }

        /// Ensures `/run/kiri-keeper/` exists (0700, owned by us) and acquires
        /// the exclusive `flock` on `daemon.lock` (0600), keeping it open for
        /// the daemon's lifetime so keepers accept `Attach` from this process.
        pub fn ensure_daemon_lock(&self) -> io::Result<()> {
            let mut guard = self.daemon_lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some() {
                return Ok(());
            }
            ensure_keeper_root(&self.root)?;
            let lock_path = self.root.join(DAEMON_LOCK_FILE);
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&lock_path)?;
            // SAFETY: exclusive non-blocking flock on a descriptor we own.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let err = io::Error::last_os_error();
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("cannot lock {}: {err}", lock_path.display()),
                ));
            }
            *guard = Some(file);
            Ok(())
        }

        /// Spawns a pod keeper via the node agent, connects to its `ctl.sock`,
        /// verifies its `SO_PEERCRED` against its record, wraps it in a
        /// [`KeeperLink`], completes `Attach`, and registers the link on
        /// `engine` so container-scoped calls and events route to it (Piece 3b-2b).
        pub fn start_for_pod(
            &self,
            engine: &Arc<Engine>,
            pod_id: &str,
            cgroup_parent: &str,
        ) -> io::Result<(LinkId, Arc<KeeperLink>, KeeperRecord)> {
            self.ensure_daemon_lock()?;
            let (pid, starttime) = engine
                .spawn_keeper(pod_id, cgroup_parent)
                .map_err(|e| io::Error::other(format!("spawn keeper for pod {pod_id}: {e:?}")))?;
            let link_id = engine.alloc_link_id();
            let weak = Arc::downgrade(engine);
            let (link, record) = connect_verified(&self.root, pod_id, Some(pid), Some(starttime), move |ev| {
                if let Some(eng) = weak.upgrade() {
                    eng.dispatch_keeper_event(link_id, ev);
                }
            })?;
            engine.register_keeper_link(link_id, link.clone());
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(pod_id);
            self.entries.lock().unwrap_or_else(|e| e.into_inner()).insert(
                pod_id.to_owned(),
                KeeperEntry {
                    link_id,
                    link: link.clone(),
                    record: record.clone(),
                    reconnects: 0,
                    last_inventory: Vec::new(),
                },
            );
            Ok((link_id, link, record))
        }

        /// Sends `Shutdown` to a pod's keeper (30 s timeout; falls back to
        /// checked-pidfd `SIGKILL` only when silent, design.md K6 / 3c-2d),
        /// unregisters its `LinkId`, and waits briefly for its pod directory
        /// to disappear.
        pub fn stop_for_pod(&self, engine: &Engine, pod_id: &str) -> io::Result<()> {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(pod_id);
            let entry = self.entries.lock().unwrap_or_else(|e| e.into_inner()).remove(pod_id);
            let pod_dir = self.root.join(pod_id);
            let (link_id, link_opt) = match entry {
                Some(e) => (Some(e.link_id), Some(e.link)),
                None => {
                    if !pod_dir.join(CTL_SOCK_FILE).exists() {
                        return Ok(());
                    }
                    match connect_verified(&self.root, pod_id, None, None, |_| {}) {
                        Ok((l, _)) => (None, Some(l)),
                        Err(_) => (None, None),
                    }
                }
            };
            if let Some(id) = link_id {
                engine.unregister_link(id);
            }
            let shutdown_ok = if let Some(link) = link_opt {
                let ok = link.shutdown(SHUTDOWN_TIMEOUT).is_ok();
                link.close();
                drop(link);
                ok
            } else {
                false
            };

            if !shutdown_ok && matches!(probe_keeper_dir(&pod_dir, pod_id), ProbeResult::Alive(_)) {
                // Piece 3c-2d (K6): the ONLY daemon kill of a keeper — on
                // StopPodSandbox after 30 s silent Shutdown, via checked pidfd.
                let _ = kill_silent_keeper_via_pidfd(&pod_dir, pod_id);
            }

            let deadline = Instant::now() + Duration::from_secs(3);
            while pod_dir.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(15));
            }
            if pod_dir.exists() && matches!(probe_keeper_dir(&pod_dir, pod_id), ProbeResult::Dead) {
                let _ = std::fs::remove_dir_all(&pod_dir);
            }
            Ok(())
        }

        pub fn link_id(&self, pod_id: &str) -> Option<LinkId> {
            self.entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(pod_id)
                .map(|e| e.link_id)
        }

        pub fn link(&self, pod_id: &str) -> Option<Arc<KeeperLink>> {
            self.entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(pod_id)
                .map(|e| e.link.clone())
        }

        fn pod_id_for_link(&self, link_id: LinkId) -> Option<String> {
            self.entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|(_, e)| e.link_id == link_id)
                .map(|(k, _)| k.clone())
        }

        /// Removes a single pod container's root directory under
        /// `/var/lib/kiri/pods/<pod_id>/<engine_id>` via the pod's keeper when
        /// live, or directly on the host if the keeper has already exited —
        /// never via the node agent (design.md K13, Piece 3o-3).
        pub fn remove_container_root(&self, pod_id: &str, engine_id: &str) {
            if let Some(link) = self.link(pod_id) {
                if link.remove(engine_id).is_ok() {
                    return;
                }
            }
            if is_valid_pod_id(pod_id) && is_valid_pod_id(engine_id) {
                let dir = pods_data_root().join(pod_id).join(engine_id);
                unmount_and_remove_tree(&dir);
            }
        }

        /// Removes the entire `/var/lib/kiri/pods/<pod_id>` directory when a
        /// pod sandbox is removed (Piece 3o-3).
        pub fn remove_pod_roots(&self, pod_id: &str) {
            if !is_valid_pod_id(pod_id) {
                return;
            }
            let pod_dir = pods_data_root().join(pod_id);
            if let Ok(entries) = std::fs::read_dir(&pod_dir) {
                for entry in entries.flatten() {
                    unmount_and_remove_tree(&entry.path());
                }
            }
            let _ = std::fs::remove_dir_all(&pod_dir);
        }

        /// Unmounts every container rootfs under `/var/lib/kiri/pods/<pod_id>/`
        /// while leaving files on disk until `RemovePodSandbox` (design.md K6 step 3).
        pub fn unmount_pod_roots(&self, pod_id: &str) {
            if !is_valid_pod_id(pod_id) {
                return;
            }
            let pod_dir = pods_data_root().join(pod_id);
            if let Ok(entries) = std::fs::read_dir(&pod_dir) {
                for entry in entries.flatten() {
                    unmount_only(&entry.path());
                }
            }
        }

        #[allow(dead_code)]
        pub fn record(&self, pod_id: &str) -> Option<KeeperRecord> {
            self.entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(pod_id)
                .map(|e| e.record.clone())
        }

        /// Walks `/run/kiri-keeper/` at daemon start, attaches up to 16 live
        /// keepers in parallel (10 s `Hello` -> pending retried every 10 s),
        /// verifies inventories and rebuilds `Engine` + `tasks`, cleans dead
        /// keepers, opens the `Retain`/`RetainLayers` gate, and starts the
        /// background pending retry worker (Pieces 3c-2a, 3c-2b, 3r-2, 3d).
        pub fn adopt_all(self: &Arc<Self>, ctx: &Arc<Ctx>) {
            let _ = self.ensure_daemon_lock();
            let known_pods = ctx.cri.store().lock().pods.clone();
            let mut live_known: Vec<(String, KeeperRecord)> = Vec::new();
            let mut live_unknown: Vec<(String, KeeperRecord)> = Vec::new();
            let mut dir_seen: HashSet<String> = HashSet::new();

            if let Ok(rd) = std::fs::read_dir(&self.root) {
                for item in rd.flatten() {
                    let name = item.file_name();
                    let Some(pod_id) = name.to_str() else { continue };
                    if pod_id == DAEMON_LOCK_FILE {
                        continue;
                    }
                    if !is_valid_pod_id(pod_id) {
                        crate::diag::warn!("ignoring non-64-hex entry under keeper root", entry = pod_id);
                        continue;
                    }
                    dir_seen.insert(pod_id.to_owned());
                    let dir = item.path();
                    let mut probe = probe_keeper_dir(&dir, pod_id);
                    if matches!(probe, ProbeResult::Starting) {
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while matches!(probe, ProbeResult::Starting) && Instant::now() < deadline {
                            std::thread::sleep(Duration::from_millis(50));
                            probe = probe_keeper_dir(&dir, pod_id);
                        }
                    }
                    match probe {
                        ProbeResult::Alive(rec) => {
                            if known_pods.contains_key(pod_id) {
                                live_known.push((pod_id.to_owned(), rec));
                            } else {
                                live_unknown.push((pod_id.to_owned(), rec));
                            }
                        }
                        ProbeResult::Starting => {
                            if known_pods.contains_key(pod_id) {
                                // Still starting / silent: keep pending, never kill.
                                if let Ok(Some(rec)) = read_record(&dir) {
                                    self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(
                                        pod_id.to_owned(),
                                        PendingKeeper { record: rec, link_id: None, first_seen: Instant::now() },
                                    );
                                }
                            }
                        }
                        ProbeResult::Dead | ProbeResult::StrayHolder { .. } => {
                            // Dead or stray lock holder: cleaned below if in cri.json, else remove stale dir.
                            if !known_pods.contains_key(pod_id) {
                                let _ = std::fs::remove_dir_all(&dir);
                            }
                        }
                    }
                }
            }

            // Shut down live keepers that are not in cri.json (design.md K3 step 3).
            for (pod_id, _rec) in live_unknown {
                crate::diag::info!("shutting down unknown pod keeper not in cri.json", pod = pod_id.as_str());
                let _ = self.stop_for_pod(&ctx.engine, &pod_id);
                self.remove_pod_roots(&pod_id);
            }

            // Attach up to MAX_PARALLEL_ATTACH (16) live known keepers in parallel,
            // batching cri.json persistence into a single flush at the end of adoption.
            let live_ids: HashSet<String> = live_known.iter().map(|(id, _)| id.clone()).collect();
            let dirty = std::sync::atomic::AtomicBool::new(false);
            for chunk in live_known.chunks(MAX_PARALLEL_ATTACH) {
                std::thread::scope(|s| {
                    for (pod_id, rec) in chunk {
                        let this = self;
                        let ctx = ctx;
                        let dirty = &dirty;
                        s.spawn(move || {
                            if this.attach_and_adopt(ctx, pod_id, rec, None, false, true) {
                                dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        });
                    }
                });
            }
            if dirty.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = ctx.cri.store().flush();
            }

            // Any pod in cri.json that was live/running (or had a dead keeper dir)
            // with no live keeper and not pending takes the dead-keeper path (K6).
            let pending_ids = self.pending_pod_ids();
            for (pod_id, pod) in &known_pods {
                if live_ids.contains(pod_id) || pending_ids.contains(pod_id) || pod.creating {
                    continue;
                }
                let has_running_ctrs = ctx
                    .cri
                    .store()
                    .lock()
                    .containers
                    .values()
                    .any(|c| c.pod == *pod_id && c.state == store::RUNNING);
                if pod.ready || has_running_ctrs || dir_seen.contains(pod_id) {
                    self.cleanup_dead_keeper(ctx, pod);
                }
            }

            self.mark_adoption_ready();
            ctx.engine.finish_adoption();

            // Spawn background retry loop for pending keepers (every 10 s, K3).
            let weak_ctx: Weak<Ctx> = Arc::downgrade(ctx);
            let _ = std::thread::Builder::new()
                .name("kiri-keeper-retry".into())
                .spawn(move || loop {
                    std::thread::sleep(PENDING_RETRY_INTERVAL);
                    let Some(ctx) = weak_ctx.upgrade() else { break };
                    let todo: Vec<(String, PendingKeeper)> = ctx
                        .keepers
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    for (pod_id, pend) in todo {
                        let dir = ctx.keepers.root.join(&pod_id);
                        match probe_keeper_dir(&dir, &pod_id) {
                            ProbeResult::Alive(rec) => {
                                let _ = ctx.keepers.attach_and_adopt(&ctx, &pod_id, &rec, pend.link_id, pend.link_id.is_some(), false);
                            }
                            ProbeResult::Dead | ProbeResult::StrayHolder { .. } => {
                                ctx.keepers.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&pod_id);
                                if let Some(lid) = pend.link_id {
                                    ctx.engine.unregister_link(lid);
                                }
                                let pod = ctx.cri.store().lock().pods.get(&pod_id).cloned();
                                if let Some(pod) = pod {
                                    ctx.keepers.cleanup_dead_keeper(&ctx, &pod);
                                }
                            }
                            ProbeResult::Starting => {}
                        }
                    }
                });
        }

        /// Handles `KeeperEvent::Closed` on `link_id` (design.md K6, Piece 3c-2c):
        /// probes keeper liveness first — a live keeper is re-attached on the
        /// same `link_id` (or placed in `pending` if silent), and ONLY a
        /// proven-dead keeper cleans up the pod and reports EXITED 255.
        pub fn handle_closed_link(&self, ctx: &Arc<Ctx>, link_id: LinkId) {
            let Some(pod_id) = self.pod_id_for_link(link_id) else {
                // Already stopped/unregistered cleanly.
                return;
            };
            let dir = self.root.join(&pod_id);
            match probe_keeper_dir(&dir, &pod_id) {
                ProbeResult::Alive(rec) => {
                    crate::diag::info!("keeper link closed while keeper is alive; re-attaching", pod = pod_id.as_str());
                    let _ = self.attach_and_adopt(ctx, &pod_id, &rec, Some(link_id), true, false);
                }
                ProbeResult::Starting => {
                    if let Ok(Some(rec)) = read_record(&dir) {
                        self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(
                            pod_id.clone(),
                            PendingKeeper { record: rec, link_id: Some(link_id), first_seen: Instant::now() },
                        );
                    }
                }
                ProbeResult::Dead | ProbeResult::StrayHolder { .. } => {
                    crate::diag::warn!("pod keeper died; cleaning up pod", pod = pod_id.as_str());
                    self.entries.lock().unwrap_or_else(|e| e.into_inner()).remove(&pod_id);
                    self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&pod_id);
                    ctx.engine.unregister_link(link_id);
                    let pod = ctx.cri.store().lock().pods.get(&pod_id).cloned();
                    if let Some(pod) = pod {
                        self.cleanup_dead_keeper(ctx, &pod);
                    }
                }
            }
        }

        /// Connects to a live keeper, completes `Attach`, `Inventory`,
        /// verification, engine/task rebuild, and `Resume` (Pieces 3c-2a/b/c, 3r-2).
        /// On `Hello`/inventory timeout while keeper stays alive, marks it
        /// `pending` instead of killing or failing the pod.
        fn attach_and_adopt(
            &self,
            ctx: &Arc<Ctx>,
            pod_id: &str,
            rec: &KeeperRecord,
            reuse_link_id: Option<LinkId>,
            is_reconnect: bool,
            defer_save: bool,
        ) -> bool {
            let link_id = reuse_link_id.unwrap_or_else(|| ctx.engine.alloc_link_id());
            let weak = Arc::downgrade(&ctx.engine);
            let conn = connect_verified(
                &self.root,
                pod_id,
                Some(rec.pid),
                Some(rec.starttime),
                move |ev| {
                    if let Some(eng) = weak.upgrade() {
                        eng.dispatch_keeper_event(link_id, ev);
                    }
                },
            );
            let (link, verified_rec) = match conn {
                Ok(v) => v,
                Err(e) => {
                    // Check if still alive -> pending (never kill for slowness, K3/K6).
                    let dir = self.root.join(pod_id);
                    if matches!(probe_keeper_dir(&dir, pod_id), ProbeResult::Alive(_)) {
                        crate::diag::warn!(
                            "live keeper did not complete Attach within 10 s; marking pending",
                            pod = pod_id,
                            error = e.to_string()
                        );
                        let mut pend = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                        pend.entry(pod_id.to_owned()).or_insert_with(|| PendingKeeper {
                            record: rec.clone(),
                            link_id: Some(link_id),
                            first_seen: Instant::now(),
                        });
                    } else {
                        self.entries.lock().unwrap_or_else(|e| e.into_inner()).remove(pod_id);
                        self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(pod_id);
                        if reuse_link_id.is_some() {
                            ctx.engine.unregister_link(link_id);
                        }
                        if let Some(pod) = ctx.cri.store().lock().pods.get(pod_id).cloned() {
                            self.cleanup_dead_keeper(ctx, &pod);
                        }
                    }
                    return false;
                }
            };

            let inv = match link.inventory_entries(CONNECT_IO_TIMEOUT) {
                Ok(entries) => entries,
                Err(e) => {
                    link.close();
                    crate::diag::warn!(
                        "live keeper did not answer Inventory; marking pending",
                        pod = pod_id,
                        error = e.to_string()
                    );
                    let mut pend = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                    pend.entry(pod_id.to_owned()).or_insert_with(|| PendingKeeper {
                        record: verified_rec,
                        link_id: Some(link_id),
                        first_seen: Instant::now(),
                    });
                    return false;
                }
            };

            ctx.engine.register_keeper_link(link_id, link.clone());
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(pod_id);
            {
                let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
                let prev_reconnects = entries.get(pod_id).map_or(0, |e| e.reconnects);
                let reconnects = prev_reconnects + u64::from(is_reconnect);
                entries.insert(
                    pod_id.to_owned(),
                    KeeperEntry {
                        link_id,
                        link: link.clone(),
                        record: verified_rec,
                        reconnects,
                        last_inventory: inv.clone(),
                    },
                );
            }
            if is_reconnect {
                self.metrics.lock().unwrap_or_else(|e| e.into_inner()).reconnects += 1;
            }

            let changed = self.reconcile_inventory(ctx, pod_id, link_id, &link, inv, defer_save);
            let _ = link.resume(CONNECT_IO_TIMEOUT);
            changed
        }

        /// Verifies each inventory entry against `cri.json`, `/proc/<pid>/stat`
        /// starttime, and `/proc/<pid>/cgroup` (equal or below), rebuilds
        /// `Engine` + `tasks` entries, kills unknown/inconsistent entries via
        /// the keeper, and emits CRI `ContainerEvent`s for every state change
        /// (design.md K5/K13, Pieces 3c-2b, 3r-2, 3d).
        fn reconcile_inventory(
            &self,
            ctx: &Arc<Ctx>,
            pod_id: &str,
            link_id: LinkId,
            link: &Arc<KeeperLink>,
            mut inv: Vec<KeeperInventoryEntry>,
            defer_save: bool,
        ) -> bool {
            let (pod, pod_ctrs) = {
                let r = ctx.cri.store().lock();
                let Some(p) = r.pods.get(pod_id).cloned() else { return false };
                let ctrs: Vec<store::CtrRec> = r.containers.values().filter(|c| c.pod == pod_id).cloned().collect();
                (p, ctrs)
            };

            let mut holder_live = false;
            let mut seen_ctr_ids: HashSet<String> = HashSet::new();
            let mut events_to_emit: Vec<(String, pb::ContainerEventType)> = Vec::new();
            let mut requeried = false;
            let mut store_dirty = false;

            let mut i = 0;
            while i < inv.len() {
                let entry = inv[i].clone();
                i += 1;

                let is_holder = entry.id == pod_id || entry.kind == "holder";
                let matched_ctr = if is_holder {
                    None
                } else {
                    pod_ctrs
                        .iter()
                        .find(|c| c.engine_id == entry.id || c.id == entry.id)
                        .cloned()
                };

                // Unknown entry not in cri.json under this pod -> kill & remove (K5).
                if !is_holder && matched_ctr.is_none() {
                    let _ = link.kill(&entry.id, libc::SIGKILL as u32);
                    let _ = link.remove(&entry.id);
                    self.metrics.lock().unwrap_or_else(|e| e.into_inner()).killed += 1;
                    continue;
                }

                // Kept exit reported by keeper during downtime.
                if entry.state == "exited" {
                    if let Some(ctr) = matched_ctr {
                        seen_ctr_ids.insert(ctr.id.clone());
                        let changed = ctx.cri.store().mutate_deferred(|recs| {
                            if let Some(c) = recs.containers.get_mut(&ctr.id) {
                                if c.state != store::EXITED || (c.exit_code == 255 && c.reason == "Unknown") {
                                    c.state = store::EXITED;
                                    c.exit_code = entry.exit_code;
                                    c.finished = if entry.exited_at_ns > 0 {
                                        entry.exited_at_ns
                                    } else {
                                        store::now()
                                    };
                                    c.reason = if entry.oom_killed {
                                        "OOMKilled"
                                    } else if entry.exit_code == 0 {
                                        "Completed"
                                    } else {
                                        "Error"
                                    }
                                    .into();
                                    return true;
                                }
                            }
                            false
                        });
                        if changed {
                            store_dirty = true;
                            events_to_emit.push((ctr.id.clone(), pb::ContainerEventType::ContainerStoppedEvent));
                        }
                    }
                    continue;
                }

                // Live entry verification (K5): starttime equal AND cgroup equal or below.
                let verified = entry.pid > 0
                    && proc_starttime(entry.pid) == Some(entry.starttime)
                    && (entry.cgroup.is_empty()
                        || proc_cgroup(entry.pid).is_some_and(|actual| cgroup_equal_or_below(&actual, &entry.cgroup)));

                if !verified {
                    self.metrics.lock().unwrap_or_else(|e| e.into_inner()).mismatched += 1;
                    if !requeried {
                        requeried = true;
                        if let Ok(fresh) = link.inventory_entries(CONNECT_IO_TIMEOUT) {
                            inv = fresh;
                            i = 0;
                            holder_live = false;
                            seen_ctr_ids.clear();
                            events_to_emit.clear();
                            continue;
                        }
                    }
                    // Still inconsistent after re-query: keeper kills through pidfd.
                    let _ = link.kill(&entry.id, libc::SIGKILL as u32);
                    self.metrics.lock().unwrap_or_else(|e| e.into_inner()).killed += 1;
                    continue;
                }

                // Verified live holder or container!
                if is_holder {
                    holder_live = true;
                    if let Some(ref spec) = pod.holder_spec {
                        let _ = ctx.engine.adopt_owned(
                            pod_id,
                            spec.clone(),
                            Vec::new(),
                            link_id,
                            entry.pid,
                            true,
                            false,
                        );
                    }
                    if !pod.holder_cgroup.is_empty() {
                        ctx.cgroups.register(pod_id, &pod.holder_cgroup);
                    }
                    self.metrics.lock().unwrap_or_else(|e| e.into_inner()).adopted += 1;
                } else if let Some(ctr) = matched_ctr {
                    seen_ctr_ids.insert(ctr.id.clone());
                    let eid = if !ctr.engine_id.is_empty() { ctr.engine_id.clone() } else { entry.id.clone() };
                    let running = entry.state == "running" || entry.state == "frozen";
                    let paused = entry.state == "frozen";
                    if let Some(ref spec) = ctr.engine_spec {
                        let layers = if !ctr.layers.is_empty() { ctr.layers.clone() } else { entry.layers.clone() };
                        let _ = ctx.engine.adopt_owned(&eid, spec.clone(), layers, link_id, entry.pid, running, paused);
                        tasks::adopt_own(NS, &ctr.id, &eid, entry.pid, running, paused, ctr.tty);
                        ctx.cri.attach_adopted_log(&ctr.id, ctr.tty);
                        if !ctr.cgroup.is_empty() {
                            ctx.cgroups.register(&ctr.id, &ctr.cgroup);
                        }
                        let target_state = if running { store::RUNNING } else { store::CREATED };
                        let changed = ctx.cri.store().mutate_deferred(|recs| {
                            if let Some(c) = recs.containers.get_mut(&ctr.id)
                                && c.state != target_state
                            {
                                c.state = target_state;
                                return true;
                            }
                            false
                        });
                        if changed {
                            store_dirty = true;
                            if target_state == store::RUNNING {
                                events_to_emit.push((ctr.id.clone(), pb::ContainerEventType::ContainerStartedEvent));
                            }
                        }
                        self.metrics.lock().unwrap_or_else(|e| e.into_inner()).adopted += 1;
                    } else {
                        // Old cri.json record without saved engine Spec -> mark EXITED 255 (K13).
                        let _ = link.kill(&entry.id, libc::SIGKILL as u32);
                        ctx.cri.store().mutate_deferred(|recs| {
                            if let Some(c) = recs.containers.get_mut(&ctr.id) {
                                c.state = store::EXITED;
                                c.exit_code = 255;
                                c.finished = store::now();
                                c.reason = "Unknown".into();
                                c.message = "missing saved engine spec for adoption".into();
                            }
                        });
                        store_dirty = true;
                        events_to_emit.push((ctr.id.clone(), pb::ContainerEventType::ContainerStoppedEvent));
                    }
                }
            }

            // Reconcile cri.json records that had no matching entry in inventory.
            let now = store::now();
            for ctr in &pod_ctrs {
                if !seen_ctr_ids.contains(&ctr.id) && ctr.state == store::RUNNING {
                    ctx.cri.store().mutate_deferred(|recs| {
                        if let Some(c) = recs.containers.get_mut(&ctr.id) {
                            c.state = store::EXITED;
                            c.exit_code = 255;
                            c.finished = now;
                            c.reason = "Unknown".into();
                            c.message = "process not found in keeper inventory".into();
                        }
                    });
                    store_dirty = true;
                    tasks::mark_dead(NS, &ctr.id, 255);
                    events_to_emit.push((ctr.id.clone(), pb::ContainerEventType::ContainerStoppedEvent));
                }
            }
            if ctx.cri.store().mutate_deferred(|recs| {
                if let Some(p) = recs.pods.get_mut(pod_id)
                    && p.ready != holder_live
                {
                    p.ready = holder_live;
                    return true;
                }
                false
            }) {
                store_dirty = true;
            }
            if store_dirty && !defer_save {
                let _ = ctx.cri.store().flush();
            }
            for (cid, kind) in events_to_emit {
                cri::emit_event(ctx, &cid, kind);
            }
            store_dirty
        }

        /// Dead-keeper cleanup for one pod (design.md K6, Piece 3c-2c):
        /// 1. `cgroup.kill` on every verified `procs/` entry under this pod's
        ///    `cgroup_parent` (p6).
        /// 2. Unpin `/run/netns/kiri-<pod-id>` after `NSFS_MAGIC` check.
        /// 3. Unmount pod roots under `/var/lib/kiri/pods/<pod-id>/` (keeping
        ///    files until `RemovePodSandbox`).
        /// 4. Remove `/run/kiri-keeper/<pod-id>`.
        /// 5. Mark containers `EXITED 255 "Unknown"`, pod `ready = false`, and
        ///    emit CRI `ContainerEvent`s.
        pub fn cleanup_dead_keeper(&self, ctx: &Arc<Ctx>, pod: &store::PodRec) {
            let eff_parent = crate::daemon::cri::pods::effective_cgroup_parent(&pod.cgroup_parent)
                .unwrap_or_else(|_| crate::daemon::cri::pods::DEFAULT_CGROUP_PARENT.to_owned());
            let pod_dir = self.root.join(&pod.id);
            let procs_dir = pod_dir.join(PROCS_DIR);

            // 1. Kill every verified cgroup in procs/.
            if let Ok(rd) = std::fs::read_dir(&procs_dir) {
                for item in rd.flatten() {
                    if let Ok(cg) = std::fs::read_to_string(item.path()) {
                        let cg = cg.trim();
                        if !cg.is_empty() {
                            let _ = cgroup_kill_checked(cg, &eff_parent);
                        }
                    }
                }
            }
            // Also kill known container/holder cgroups from cri.json as belt-and-suspenders.
            if !pod.holder_cgroup.is_empty() {
                let _ = cgroup_kill_checked(&pod.holder_cgroup, &eff_parent);
            }
            let member_cgroups: Vec<(String, String, String)> = ctx
                .cri
                .store()
                .lock()
                .containers
                .values()
                .filter(|c| c.pod == pod.id)
                .map(|c| (c.id.clone(), c.engine_id.clone(), c.cgroup.clone()))
                .collect();
            for (_, _, cg) in &member_cgroups {
                if !cg.is_empty() {
                    let _ = cgroup_kill_checked(cg, &eff_parent);
                }
            }

            // 2. Unpin netns (NSFS_MAGIC checked).
            if !pod.host_network() {
                let pin_path = if !pod.netns_path.is_empty() {
                    PathBuf::from(&pod.netns_path)
                } else {
                    crate::daemon::netns::pod_pin_path(&pod.id)
                };
                let _ = crate::daemon::netns::unpin_verified(&pin_path);
            }

            // 3. Unmount pod roots (files stay until RemovePodSandbox).
            self.unmount_pod_roots(&pod.id);

            // 4. Remove stale keeper state directory.
            let _ = std::fs::remove_dir_all(&pod_dir);

            // 5. Mark containers EXITED 255 "Unknown", pod not ready, forget engine entries, emit events.
            let now = store::now();
            let mut stopped_ids: Vec<String> = Vec::new();
            let _ = ctx.cri.store().mutate(|recs| {
                if let Some(p) = recs.pods.get_mut(&pod.id) {
                    p.ready = false;
                }
                for c in recs.containers.values_mut() {
                    if c.pod == pod.id && c.state == store::RUNNING {
                        c.state = store::EXITED;
                        c.exit_code = 255;
                        c.finished = now;
                        c.reason = "Unknown".into();
                        c.message = "pod keeper exited unexpectedly".into();
                        stopped_ids.push(c.id.clone());
                    }
                }
                Ok(())
            });
            ctx.engine.mark_owned_dead(&pod.id, 255);
            let _ = ctx.engine.forget_owned(&pod.id);
            ctx.cgroups.unregister(&pod.id);
            for (cid, eid, _) in &member_cgroups {
                tasks::mark_dead(NS, cid, 255);
                if !eid.is_empty() {
                    ctx.engine.mark_owned_dead(eid, 255);
                    let _ = ctx.engine.forget_owned(eid);
                }
                ctx.cgroups.unregister(cid);
            }
            for cid in stopped_ids {
                cri::emit_event(ctx, &cid, pb::ContainerEventType::ContainerStoppedEvent);
            }
        }

        /// Returns live keeper metrics for `crictl info` / daemon status (Piece 3m):
        /// per-keeper Pss (KiB), log bytes written/dropped, back-pressure ms,
        /// detached ms, late replies, reconnects, pending count, and adoption counters.
        pub fn metrics_json(&self) -> Value {
            let m = self.metrics.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let pending_ids: Vec<String> = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .cloned()
                .collect();
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let mut per_pod = Vec::with_capacity(entries.len());
            let mut total_pss_kib: u64 = 0;
            let mut total_log_written: u64 = 0;
            let mut total_log_dropped: u64 = 0;
            let mut total_bp_ms: u64 = 0;
            let mut total_detached_ms: u64 = 0;
            let mut total_late_replies: u64 = 0;

            for (pod_id, e) in entries.iter() {
                let pss = read_pss_kib(e.record.pid).unwrap_or(0);
                let late = e.link.late_replies();
                let mut written = 0u64;
                let mut dropped = 0u64;
                let mut bp_ms = 0u64;
                let mut det_ms = 0u64;
                for item in &e.last_inventory {
                    written = written.saturating_add(item.log_bytes_written);
                    dropped = dropped.saturating_add(item.log_bytes_dropped);
                    bp_ms = bp_ms.saturating_add(item.backpressure_ms);
                    det_ms = det_ms.max(item.detached_ms);
                }
                total_pss_kib = total_pss_kib.saturating_add(pss);
                total_log_written = total_log_written.saturating_add(written);
                total_log_dropped = total_log_dropped.saturating_add(dropped);
                total_bp_ms = total_bp_ms.saturating_add(bp_ms);
                total_detached_ms = total_detached_ms.saturating_add(det_ms);
                total_late_replies = total_late_replies.saturating_add(late);
                per_pod.push(json!({
                    "podId": pod_id,
                    "pid": e.record.pid,
                    "protocol": e.record.protocol,
                    "pssKiB": pss,
                    "logBytesWritten": written,
                    "logBytesDropped": dropped,
                    "backpressureMs": bp_ms,
                    "detachedMs": det_ms,
                    "lateReplies": late,
                    "reconnects": e.reconnects,
                }));
            }
            json!({
                "adoptionReady": self.is_adoption_ready(),
                "live": entries.len(),
                "pending": pending_ids.len(),
                "pendingPods": pending_ids,
                "adopted": m.adopted,
                "killed": m.killed,
                "mismatched": m.mismatched,
                "reconnects": m.reconnects,
                "totalPssKiB": total_pss_kib,
                "totalLogBytesWritten": total_log_written,
                "totalLogBytesDropped": total_log_dropped,
                "totalBackpressureMs": total_bp_ms,
                "totalDetachedMs": total_detached_ms,
                "totalLateReplies": total_late_replies,
                "keepers": per_pod,
            })
        }
    }

    /// Probes one `/run/kiri-keeper/<pod-id>` directory for liveness using
    /// `flock(LOCK_SH|LOCK_NB)` and the keeper's atomic record (design.md K3).
    pub fn probe_keeper_dir(dir: &Path, pod_id: &str) -> ProbeResult {
        if !is_valid_pod_id(pod_id) {
            return ProbeResult::Dead;
        }
        let lock_path = dir.join(LOCK_FILE);
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(_) => return ProbeResult::Dead,
        };
        // SAFETY: non-blocking shared flock probe; immediately unlocked on success.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
            drop(file);
            return ProbeResult::Dead;
        }
        drop(file);

        let Ok(Some(rec)) = read_record(dir) else {
            return ProbeResult::Starting;
        };
        if rec.pod_id != pod_id {
            return ProbeResult::StrayHolder { record: rec };
        }
        if is_record_live(&rec) {
            ProbeResult::Alive(rec)
        } else {
            ProbeResult::StrayHolder { record: rec }
        }
    }

    fn is_record_live(rec: &KeeperRecord) -> bool {
        if proc_starttime(rec.pid) != Some(rec.starttime) {
            return false;
        }
        let Ok(md) = std::fs::metadata(format!("/proc/{}/exe", rec.pid)) else {
            return false;
        };
        // SAFETY: geteuid has no preconditions.
        let want_uid = unsafe { libc::geteuid() };
        md.uid() == want_uid && md.dev() == rec.exe_dev && md.ino() == rec.exe_ino
    }

    /// Walks `root` (`/run/kiri-keeper/`) and verifies every live keeper speaks
    /// exactly `KEEPER_PROTOCOL` (design.md K11, Piece 3v-1). Returns all live
    /// records on success, or the first mismatch error (caller exits 78).
    pub fn check_all_protocols(root: &Path) -> Result<Vec<KeeperRecord>, KeeperProtocolMismatch> {
        let mut live = Vec::new();
        let Ok(rd) = std::fs::read_dir(root) else {
            return Ok(live);
        };
        for item in rd.flatten() {
            let name = item.file_name();
            let Some(pod_id) = name.to_str() else { continue };
            if !is_valid_pod_id(pod_id) {
                continue;
            }
            if let ProbeResult::Alive(rec) = probe_keeper_dir(&item.path(), pod_id) {
                check_keeper_protocol(rec.protocol)?;
                live.push(rec);
            }
        }
        Ok(live)
    }

    /// Lists all live keeper records currently running under `root` (used by
    /// `kiri keeper list`, `kiri keeper check`, and `running_containers()`).
    pub fn list_live_keepers(root: &Path) -> Vec<KeeperRecord> {
        let mut live = Vec::new();
        let Ok(rd) = std::fs::read_dir(root) else {
            return live;
        };
        for item in rd.flatten() {
            let name = item.file_name();
            let Some(pod_id) = name.to_str() else { continue };
            if !is_valid_pod_id(pod_id) {
                continue;
            }
            if let ProbeResult::Alive(rec) = probe_keeper_dir(&item.path(), pod_id) {
                live.push(rec);
            }
        }
        live.sort_by(|a, b| a.pod_id.cmp(&b.pod_id));
        live
    }

    /// Validates that `cg_path` is strictly a direct child of `effective_cg_parent`
    /// whose leaf name is either a 64-hex container/holder ID or `kiri-<64-hex>.scope`
    /// (design.md K6, p6). Prevents a stale or forged `procs/` entry from ever
    /// naming another pod's cgroup or a parent slice.
    pub fn is_valid_pod_proc_cgroup(cg_path: &str, effective_cg_parent: &str) -> bool {
        if cg_path.is_empty() || cg_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return false;
        }
        let norm_parent = effective_cg_parent.trim_end_matches('/');
        if !norm_parent.starts_with('/') || norm_parent == "/" || norm_parent.contains("..") {
            return false;
        }
        let rel = cg_path
            .strip_prefix("/sys/fs/cgroup/unified")
            .or_else(|| cg_path.strip_prefix("/sys/fs/cgroup"))
            .unwrap_or(cg_path)
            .trim_end_matches('/');
        if rel.split('/').any(|s| s == "." || s == "..") {
            return false;
        }
        let Some(rest) = rel.strip_prefix(norm_parent).and_then(|r| r.strip_prefix('/')) else {
            return false;
        };
        if rest.is_empty() || rest.contains('/') {
            return false;
        }
        is_valid_pod_id(rest)
            || rest
                .strip_prefix("kiri-")
                .and_then(|s| s.strip_suffix(".scope"))
                .is_some_and(is_valid_pod_id)
    }

    /// Writes `1` to `<cgroup>/cgroup.kill` (with `cgroup.procs` fallback on
    /// kernels without `cgroup.kill`) after verifying `cg_path` lies strictly
    /// under `effective_cg_parent` with a 64-hex or `kiri-<64-hex>.scope` leaf
    /// (design.md K6, Pieces 3c-2c & 3c-2d).
    pub fn cgroup_kill_checked(cg_path: &str, effective_cg_parent: &str) -> io::Result<()> {
        if !is_valid_pod_proc_cgroup(cg_path, effective_cg_parent) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refused cgroup.kill on {cg_path:?} outside pod cgroup_parent {effective_cg_parent:?}"),
            ));
        }
        let full = if cg_path.starts_with("/sys/fs/cgroup") {
            PathBuf::from(cg_path)
        } else {
            PathBuf::from("/sys/fs/cgroup").join(cg_path.trim_start_matches('/'))
        };
        let kill_file = full.join("cgroup.kill");
        if std::fs::write(&kill_file, b"1").is_ok() {
            return Ok(());
        }
        // Fallback for older cgroup v2 kernels without cgroup.kill: signal PIDs in cgroup.procs.
        if let Ok(procs) = std::fs::read_to_string(full.join("cgroup.procs")) {
            for line in procs.lines() {
                if let Ok(pid) = line.trim().parse::<libc::pid_t>()
                    && pid > 1
                {
                    // SAFETY: PID read directly from verified container cgroup.procs.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }
        Ok(())
    }

    /// Sends `SIGKILL` to a silent keeper through a `pidfd_open` descriptor
    /// verified AFTER opening against `(starttime, exe_dev, exe_ino, uid)` so
    /// PID reuse can never kill an unrelated process (design.md K6, Piece 3c-2d).
    pub fn kill_silent_keeper_via_pidfd(dir: &Path, pod_id: &str) -> io::Result<bool> {
        let Some(rec) = read_record(dir)? else {
            return Ok(false);
        };
        if rec.pod_id != pod_id {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "keeper record pod_id mismatch"));
        }
        // SAFETY: SYS_pidfd_open on recorded PID.
        let raw_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, rec.pid as libc::pid_t, 0u32) };
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(false);
            }
            return Err(err);
        }
        // SAFETY: fresh pidfd owned by us.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };

        // Re-verify starttime and exe inode AFTER pidfd_open so PID reuse is impossible.
        if !is_record_live(&rec) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keeper pid {} identity changed (PID reuse); refusing SIGKILL", rec.pid),
            ));
        }

        // SAFETY: valid pidfd verified against record identity.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(false);
            }
            return Err(err);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if matches!(probe_keeper_dir(dir, pod_id), ProbeResult::Dead) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(true)
    }

    /// Reads the cgroup v2 path (`0::<path>`) of `pid` from `/proc/<pid>/cgroup`.
    pub fn proc_cgroup(pid: u32) -> Option<String> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("0::") {
                return Some(rest.trim().to_owned());
            }
        }
        None
    }

    /// Whether `actual` cgroup path equals `expected` or lies beneath it
    /// (design.md K5: containers may create sub-cgroups like systemd/KinD).
    pub fn cgroup_equal_or_below(actual: &str, expected: &str) -> bool {
        fn norm(s: &str) -> &str {
            s.strip_prefix("/sys/fs/cgroup/unified")
                .or_else(|| s.strip_prefix("/sys/fs/cgroup"))
                .unwrap_or(s)
                .trim_end_matches('/')
        }
        let a = norm(actual);
        let e = norm(expected);
        if e.is_empty() {
            return false;
        }
        a == e || a.strip_prefix(e).is_some_and(|rest| rest.starts_with('/'))
    }

    /// Reads `Pss:` (in KiB) from `/proc/<pid>/smaps_rollup` (Piece 3m).
    pub fn read_pss_kib(pid: u32) -> Option<u64> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Pss:") {
                return rest.split_whitespace().next()?.parse().ok();
            }
        }
        None
    }

    /// Connects to `<root>/<pod_id>/ctl.sock`, checks the record and the peer's
    /// `SO_PEERCRED` (`pid`, `uid`, `starttime`, `pod_id == dir_name`; design.md
    /// K3 p7), wraps the stream in a [`KeeperLink`], sends `Attach`, and
    /// verifies `KeeperHello`.
    pub fn connect_verified<F>(
        root: &Path,
        pod_id: &str,
        expected_pid: Option<u32>,
        expected_starttime: Option<u64>,
        on_event: F,
    ) -> io::Result<(Arc<KeeperLink>, KeeperRecord)>
    where
        F: Fn(KeeperEvent<'_>) + Send + 'static,
    {
        if !is_valid_pod_id(pod_id) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid pod id: {pod_id:?}")));
        }
        let dir = root.join(pod_id);
        let rec = read_record(&dir)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing or invalid keeper record for pod {pod_id}"))
        })?;
        if rec.pod_id != pod_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keeper record pod_id {:?} does not match directory {pod_id:?}", rec.pod_id),
            ));
        }
        if let Some(pid) = expected_pid
            && rec.pid != pid
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keeper record pid {} != spawned pid {pid}", rec.pid),
            ));
        }
        if let Some(st) = expected_starttime
            && rec.starttime != st
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keeper record starttime {} != spawned starttime {st}", rec.starttime),
            ));
        }

        let sock_path = dir.join(CTL_SOCK_FILE);
        let stream = UnixStream::connect(&sock_path)?;
        verify_keeper_peer(&stream, &rec)?;

        let link = KeeperLink::new(pod_id.to_owned(), stream, on_event)?;
        let (protocol, _, _, _) = link
            .attach(Some(&rec), CONNECT_IO_TIMEOUT)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("keeper attach failed: {e}")))?;
        if protocol != KEEPER_PROTOCOL {
            link.close();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("keeper protocol {protocol} != expected {KEEPER_PROTOCOL}"),
            ));
        }
        Ok((link, rec))
    }

    /// Verifies `SO_PEERCRED` on `stream` against `rec` (design.md K3, p7).
    pub fn verify_keeper_peer(stream: &UnixStream, rec: &KeeperRecord) -> io::Result<()> {
        let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid `ucred` buffer and open Unix socket descriptor.
        let r = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: geteuid has no preconditions.
        let want_uid = unsafe { libc::geteuid() };
        if cred.uid != want_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keeper SO_PEERCRED uid {} != {want_uid}", cred.uid),
            ));
        }
        if cred.pid <= 0 || cred.pid as u32 != rec.pid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keeper SO_PEERCRED pid {} != record pid {}", cred.pid, rec.pid),
            ));
        }
        if proc_starttime(rec.pid) != Some(rec.starttime) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keeper pid {} starttime does not match record {}", rec.pid, rec.starttime),
            ));
        }
        Ok(())
    }

    pub fn read_record(dir: &Path) -> io::Result<Option<KeeperRecord>> {
        let path = dir.join(RECORD_FILE);
        let f = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut buf = Vec::new();
        f.take((MAX_RECORD_BYTES + 1) as u64).read_to_end(&mut buf)?;
        if buf.len() > MAX_RECORD_BYTES {
            return Ok(None);
        }
        let Ok(text) = std::str::from_utf8(&buf) else { return Ok(None) };
        Ok(KeeperRecord::parse(text))
    }

    pub fn proc_starttime(pid: u32) -> Option<u64> {
        if pid == 0 {
            return None;
        }
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let tail = stat.rsplit_once(')')?.1;
        let mut fields = tail.split_whitespace();
        let state = fields.next()?;
        if matches!(state, "Z" | "X" | "x") {
            return None;
        }
        fields.nth(18)?.parse().ok()
    }

    pub fn pods_data_root() -> PathBuf {
        let base = match std::env::var_os("KIRI_AGENT_DATA") {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => PathBuf::from("/var/lib/kiri"),
        };
        base.join("pods")
    }

    fn unmount_only(base: &Path) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let rootfs = base.join("rootfs");
        if let Ok(c) = CString::new(rootfs.as_os_str().as_bytes()) {
            for _ in 0..8 {
                // SAFETY: valid NUL-terminated path; lazy unmount on a pod rootfs.
                if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } != 0 {
                    break;
                }
            }
        }
    }

    pub fn unmount_and_remove_tree(base: &Path) {
        unmount_only(base);
        let _ = std::fs::remove_dir_all(base);
    }

    fn ensure_keeper_root(root: &Path) -> io::Result<()> {
        match DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let md = std::fs::symlink_metadata(root)?;
        if !md.file_type().is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: not a directory", root.display())));
        }
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if md.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: owned by uid {}, expected {euid}", root.display(), md.uid()),
            ));
        }
        if md.mode() & 0o077 != 0 {
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::net::UnixListener;

        #[test]
        fn stand_in_keeper_with_mismatched_peercred_pid_is_refused() {
            let root = PathBuf::from(format!("/tmp/kd-p7-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            ensure_keeper_root(&root).unwrap();
            let pod = "d".repeat(64);
            let dir = root.join(&pod);
            DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let sock = dir.join(CTL_SOCK_FILE);
            let listener = UnixListener::bind(&sock).unwrap();

            // Record names PID 1 (definitely not our test process PID listening on ctl.sock).
            let rec = KeeperRecord {
                pod_id: pod.clone(),
                pid: 1,
                starttime: proc_starttime(1).unwrap_or(1),
                cgroup_parent: "/kiri-pods".to_owned(),
                protocol: KEEPER_PROTOCOL,
                exe_dev: 1,
                exe_ino: 2,
                daemon_dev: 1,
                daemon_ino: 2,
            };
            std::fs::write(dir.join(RECORD_FILE), rec.encode()).unwrap();

            let srv = std::thread::spawn(move || {
                let _ = listener.accept();
            });
            let err = connect_verified(&root, &pod, None, None, |_| {}).unwrap_err();
            let _ = srv.join();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "stand-in keeper must be refused: {err}");
            assert!(err.to_string().contains("SO_PEERCRED pid"), "{err}");

            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn record_with_mismatched_pod_id_is_refused() {
            let root = PathBuf::from(format!("/tmp/kd-podid-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            ensure_keeper_root(&root).unwrap();
            let pod_dir_name = "e".repeat(64);
            let other_pod = "f".repeat(64);
            let dir = root.join(&pod_dir_name);
            DirBuilder::new().mode(0o700).create(&dir).unwrap();

            let rec = KeeperRecord {
                pod_id: other_pod,
                pid: std::process::id(),
                starttime: proc_starttime(std::process::id()).unwrap_or(1),
                cgroup_parent: "/kiri-pods".to_owned(),
                protocol: KEEPER_PROTOCOL,
                exe_dev: 1,
                exe_ino: 2,
                daemon_dev: 1,
                daemon_ino: 2,
            };
            std::fs::write(dir.join(RECORD_FILE), rec.encode()).unwrap();

            let err = connect_verified(&root, &pod_dir_name, None, None, |_| {}).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("does not match directory"), "{err}");

            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn daemon_lock_blocks_second_holder() {
            let root = PathBuf::from(format!("/tmp/kd-lock-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let k1 = Keepers::new(root.clone());
            k1.ensure_daemon_lock().unwrap();
            let k2 = Keepers::new(root.clone());
            let err = k2.ensure_daemon_lock().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "second daemon lock must fail: {err}");
            drop(k1);
            let _ = std::fs::remove_dir_all(&root);
        }

        #[test]
        fn procs_cgroup_validation_blocks_other_pods_and_accepts_scopes() {
            let cid = "a".repeat(64);
            let p1 = "/kubepods/burstable/pod1";
            let p2 = "/kubepods/burstable/pod2";
            assert!(is_valid_pod_proc_cgroup(&format!("/sys/fs/cgroup{p1}/{cid}"), p1));
            assert!(is_valid_pod_proc_cgroup(&format!("{p1}/{cid}"), p1));
            assert!(is_valid_pod_proc_cgroup(&format!("{p1}/kiri-{cid}.scope"), p1));
            // Must reject another pod's cgroup, parent traversal, non-hex leaf, or nested sub-cgroup.
            assert!(!is_valid_pod_proc_cgroup(&format!("{p2}/{cid}"), p1));
            assert!(!is_valid_pod_proc_cgroup(&format!("{p1}/../pod2/{cid}"), p1));
            assert!(!is_valid_pod_proc_cgroup(&format!("{p1}/not-hex"), p1));
            assert!(!is_valid_pod_proc_cgroup(&format!("{p1}/{cid}/nested"), p1));
            assert!(!is_valid_pod_proc_cgroup(p1, p1));

            // Equal-or-below cgroup check for adoption (containers creating sub-cgroups).
            assert!(cgroup_equal_or_below(&format!("{p1}/{cid}"), &format!("{p1}/{cid}")));
            assert!(cgroup_equal_or_below(&format!("{p1}/{cid}/sub/init.scope"), &format!("/sys/fs/cgroup{p1}/{cid}")));
            assert!(!cgroup_equal_or_below(&format!("{p2}/{cid}"), &format!("{p1}/{cid}")));
            assert!(!cgroup_equal_or_below(&format!("{p1}/{cid}extra"), &format!("{p1}/{cid}")));
        }

        #[test]
        fn forged_record_pid_reuse_and_protocol_mismatch_are_rejected() {
            let root = PathBuf::from(format!("/tmp/kd-3c2-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            ensure_keeper_root(&root).unwrap();
            let pod = "1".repeat(64);
            let dir = root.join(&pod);
            DirBuilder::new().mode(0o700).create(&dir).unwrap();

            // Hold flock in this test process while writing a forged record naming wrong starttime.
            let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join(LOCK_FILE)).unwrap();
            assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
            let me_md = std::fs::metadata("/proc/self/exe").unwrap();
            let forged = KeeperRecord {
                pod_id: pod.clone(),
                pid: std::process::id(),
                starttime: proc_starttime(std::process::id()).unwrap().wrapping_add(99),
                cgroup_parent: "/kiri-pods".into(),
                protocol: KEEPER_PROTOCOL,
                exe_dev: me_md.dev(),
                exe_ino: me_md.ino(),
                daemon_dev: me_md.dev(),
                daemon_ino: me_md.ino(),
            };
            std::fs::write(dir.join(RECORD_FILE), forged.encode()).unwrap();
            assert!(matches!(probe_keeper_dir(&dir, &pod), ProbeResult::StrayHolder { .. }));
            // Pidfd kill must refuse a reused/mismatched PID without killing self!
            let err = kill_silent_keeper_via_pidfd(&dir, &pod).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

            // Protocol mismatch detected by check_all_protocols.
            let mismatch = KeeperRecord {
                starttime: proc_starttime(std::process::id()).unwrap(),
                protocol: KEEPER_PROTOCOL + 1,
                ..forged
            };
            std::fs::write(dir.join(RECORD_FILE), mismatch.encode()).unwrap();
            assert!(matches!(probe_keeper_dir(&dir, &pod), ProbeResult::Alive(_)));
            let pm = check_all_protocols(&root).unwrap_err();
            assert_eq!(pm.keeper, KEEPER_PROTOCOL + 1);

            // Non-hex directory is ignored by check_all_protocols.
            std::fs::create_dir_all(root.join("not-a-hex-pod")).unwrap();
            let ok_rec = KeeperRecord { protocol: KEEPER_PROTOCOL, ..mismatch };
            std::fs::write(dir.join(RECORD_FILE), ok_rec.encode()).unwrap();
            assert_eq!(check_all_protocols(&root).unwrap().len(), 1);

            drop(lock);
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;

    use crate::daemon::engine::Engine;

    #[derive(Debug, Default)]
    pub struct Keepers;

    impl Keepers {
        #[allow(dead_code)]
        pub fn ensure_daemon_lock(&self) -> io::Result<()> {
            Ok(())
        }

        #[allow(dead_code)]
        pub fn is_adoption_ready(&self) -> bool {
            true
        }

        #[allow(dead_code)]
        pub fn is_silent_for_not_ready(&self, _pod_id: &str) -> bool {
            false
        }

        #[allow(dead_code)]
        pub fn metrics_json(&self) -> serde_json::Value {
            serde_json::Value::Null
        }

        #[allow(dead_code)]
        pub fn start_for_pod(&self, _engine: &Engine, _pod_id: &str, _cgroup_parent: &str) -> io::Result<()> {
            Ok(())
        }

        #[allow(dead_code)]
        pub fn stop_for_pod(&self, _pod_id: &str) -> io::Result<()> {
            Ok(())
        }
    }
}

pub use imp::Keepers;
#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use imp::{
    ProbeResult, cgroup_equal_or_below, cgroup_kill_checked, check_all_protocols, connect_verified,
    default_root, is_valid_pod_proc_cgroup, kill_silent_keeper_via_pidfd, list_live_keepers,
    pods_data_root, probe_keeper_dir, proc_cgroup, proc_starttime, read_pss_kib, read_record,
    unmount_and_remove_tree, verify_keeper_peer,
};

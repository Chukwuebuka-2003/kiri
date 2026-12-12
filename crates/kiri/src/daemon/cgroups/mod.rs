//! Cgroup management helpers for Linux node mode (Pieces 3g-1, 3g-2, 3g-3).

#[cfg(any(target_os = "linux", all(unix, test)))]
pub mod systemd;

/// Default systemd slice for CRI pod holders and containers when kubelet
/// supplies no `cgroup_parent` (or a non-slice cgroupfs path under systemd driver).
pub const DEFAULT_POD_SLICE: &str = "kiri-pods.slice";

/// Default systemd slice for Docker and containerd-API containers on Linux nodes
/// when the systemd cgroup driver is active (Piece 3g-3).
pub const DEFAULT_CONTAINER_SLICE: &str = "kiri.slice";

/// Whether the systemd cgroup driver is active for this daemon (Pieces 3g-2, 3g-3).
///
/// Active in Linux node mode when systemd is PID 1 (`/run/systemd/system`),
/// the system D-Bus socket exists, and cgroup v2 is mounted at `/sys/fs/cgroup`,
/// unless overridden by `KIRI_CGROUP_DRIVER=cgroupfs`.
pub fn systemd_driver_active() -> bool {
    #[cfg(target_os = "linux")]
    {
        if !crate::node::node_mode() {
            return false;
        }
        if let Ok(v) = std::env::var("KIRI_CGROUP_DRIVER") {
            match v.trim().to_ascii_lowercase().as_str() {
                "cgroupfs" => return false,
                "systemd" => return true,
                _ => {}
            }
        }
        std::path::Path::new("/run/systemd/system").is_dir()
            && std::path::Path::new(systemd::SYSTEM_BUS_PATH).exists()
            && std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Returns the transient systemd scope unit name for container/holder `id`.
pub fn scope_unit_name(id: &str) -> String {
    format!("kiri-{id}.scope")
}

/// Returns the expected cgroupfs path for container/holder `id` beneath `parent`:
/// `<parent>/kiri-<id>.scope` under the systemd driver, or `<parent>/<id>` under cgroupfs.
pub fn container_cgroup_path(parent: &str, id: &str) -> String {
    let parent = parent.trim_end_matches('/');
    if systemd_driver_active() {
        format!("{parent}/{}", scope_unit_name(id))
    } else {
        format!("{parent}/{id}")
    }
}

/// Validates a systemd `.slice` unit name (e.g. `kubepods-burstable-pod123.slice`
/// or `kiri-pods.slice`) and expands it into its cgroup v2 hierarchy path:
/// `a-b-c.slice` -> `/a.slice/a-b.slice/a-b-c.slice`.
pub fn slice_to_cgroup_path(slice: &str) -> Result<String, String> {
    let stem = slice
        .strip_suffix(".slice")
        .ok_or_else(|| format!("invalid systemd slice {slice:?}: must end with .slice"))?;
    if stem.is_empty() || stem.starts_with('-') || stem.ends_with('-') || stem.contains("--") {
        return Err(format!("invalid systemd slice {slice:?}"));
    }
    if !stem
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'\\'))
    {
        return Err(format!("invalid characters in systemd slice {slice:?}"));
    }
    if stem.contains("..") {
        return Err(format!("invalid systemd slice {slice:?}"));
    }
    // Reject reserved host system/user/init slices so a CRI client cannot
    // place pod scopes directly into host daemon or user session slices.
    let root_part = stem.split('-').next().unwrap_or("");
    if matches!(root_part, "system" | "user" | "init") {
        return Err(format!("reserved systemd slice {slice:?} is not allowed"));
    }
    let mut path = String::new();
    let mut prefix = String::new();
    for part in stem.split('-') {
        if part.is_empty() {
            return Err(format!("invalid systemd slice {slice:?}"));
        }
        if !prefix.is_empty() {
            prefix.push('-');
        }
        prefix.push_str(part);
        path.push('/');
        path.push_str(&prefix);
        path.push_str(".slice");
    }
    Ok(path)
}

/// Parses a CRI `cgroup_parent` string under the systemd cgroup driver,
/// returning `(slice_unit_name, cgroupfs_parent_path)`.
///
/// Accepts:
/// - Empty -> `("kiri-pods.slice", "/kiri.slice/kiri-pods.slice")`
/// - Systemd slice path (e.g. `/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.slice`)
/// - Bare systemd slice unit (e.g. `kubepods-burstable-pod123.slice`)
/// - Legacy OCI `slice:prefix:name` where `slice` ends with `.slice`
/// - Plain cgroupfs path (e.g. `/kiri-pods/restart-test` from crictl/tests) -> mapped to `kiri-pods.slice`
pub fn parse_systemd_slice(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((DEFAULT_POD_SLICE.to_owned(), slice_to_cgroup_path(DEFAULT_POD_SLICE)?));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(format!("invalid cgroup_parent {raw:?}"));
    }
    // 1. Legacy OCI `slice:prefix:name` form.
    if !trimmed.starts_with('/') && trimmed.contains(':') {
        let first = trimmed.split(':').next().unwrap_or("");
        if first.ends_with(".slice") {
            let path = slice_to_cgroup_path(first)?;
            return Ok((first.to_owned(), path));
        }
    }
    // 2. Bare `.slice` unit name.
    if !trimmed.contains('/') && trimmed.ends_with(".slice") {
        let path = slice_to_cgroup_path(trimmed)?;
        return Ok((trimmed.to_owned(), path));
    }
    // 3. Absolute path (either ending in `.slice` or plain cgroupfs path).
    let norm = crate::daemon::hostopts::normalize_cgroup_parent(trimmed)?;
    if let Some(last) = norm.rsplit('/').next()
        && last.ends_with(".slice")
    {
        let expected = slice_to_cgroup_path(last)?;
        if norm != expected {
            return Err(format!("invalid systemd slice path {raw:?}: expected {expected}"));
        }
        return Ok((last.to_owned(), expected));
    }
    // Valid non-slice cgroupfs path (e.g. `/kiri-pods/restart-test`): place under
    // `kiri-pods.slice` so systemd manages the transient scopes cleanly.
    Ok((DEFAULT_POD_SLICE.to_owned(), slice_to_cgroup_path(DEFAULT_POD_SLICE)?))
}

/// Chooses the target systemd slice unit name for a container start in
/// `Engine::start_on_vm` (Pieces 3g-2 & 3g-3).
///
/// - For CRI pod holders/containers (`is_cri_pod = true`): uses the pod's
///   `.slice` (or [`DEFAULT_POD_SLICE`]).
/// - For Docker and containerd-API containers (`is_cri_pod = false`): uses a
///   user-specified `.slice` if provided, otherwise [`DEFAULT_CONTAINER_SLICE`]
///   (`kiri.slice`).
pub fn slice_for_container(raw_parent: &str, is_cri_pod: bool) -> String {
    let trimmed = raw_parent.trim();
    if trimmed.is_empty() {
        return if is_cri_pod {
            DEFAULT_POD_SLICE.to_owned()
        } else {
            DEFAULT_CONTAINER_SLICE.to_owned()
        };
    }
    if let Ok((slice, _)) = parse_systemd_slice(trimmed) {
        // When a non-CRI container passes a non-slice path, keep it under kiri.slice.
        if !is_cri_pod && !trimmed.ends_with(".slice") && slice == DEFAULT_POD_SLICE {
            return DEFAULT_CONTAINER_SLICE.to_owned();
        }
        return slice;
    }
    if is_cri_pod {
        DEFAULT_POD_SLICE.to_owned()
    } else {
        DEFAULT_CONTAINER_SLICE.to_owned()
    }
}

/// RAII guard for a transient systemd scope created around container/holder
/// `clone3(CLONE_INTO_CGROUP)` (Pieces 3g-2 & 3g-3).
///
/// 1. Spawns `kiri-init --scope-helper` holding an open stdin pipe.
/// 2. Calls systemd D-Bus `StartTransientUnit(unit, "replace", PIDs=[helper], Slice=slice, Delegate=true)`.
/// 3. Reads `/proc/<helper>/cgroup` for the authoritative cgroupfs path.
/// 4. On [`ScopeGuard::commit`], closes the helper's stdin pipe, reaps the helper,
///    and applies exact `pids.max` (if > 0) now that the helper is gone.
/// 5. On [`Drop`] without `commit` (e.g. failed clone), kills/reaps the helper
///    and calls `StopUnit(unit)` so no empty scope is ever leaked.
#[cfg(target_os = "linux")]
pub struct ScopeGuard {
    unit: String,
    cgroup_path: String,
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    committed: bool,
}

#[cfg(target_os = "linux")]
impl ScopeGuard {
    pub fn create(unit: &str, slice: &str) -> std::io::Result<Self> {
        use std::io;
        use std::os::fd::AsRawFd;
        use std::process::{Command, Stdio};

        let pinned_fd = crate::guest::pinned_agent_fd().ok();
        let init_bin = match &pinned_fd {
            Some(fd) => std::path::PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd())),
            None => std::path::PathBuf::from("/usr/bin/kiri-init"),
        };
        let mut child = Command::new(&init_bin)
            .arg("--scope-helper")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| io::Error::new(e.kind(), format!("spawn scope helper ({}): {e}", init_bin.display())))?;
        drop(pinned_fd);
        let stdin = child.stdin.take();
        let pid = child.id();

        let start_res = systemd::SystemdClient::connect().and_then(|mut client| {
            match client.start_scope(unit, slice, &[pid]) {
                Err(e) if e.bus_error_name() == Some("org.freedesktop.systemd1.UnitExists") => {
                    let _ = client.stop_unit(unit);
                    client.start_scope(unit, slice, &[pid])
                }
                other => other,
            }
        });
        if let Err(e) = start_res {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other(format!("systemd start scope {unit} in {slice}: {e}")));
        }

        let cgroup_path = match read_proc_cgroup_v2(pid) {
            Some(p) if p.ends_with(&format!("/{unit}")) => p,
            other => {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                if let Ok(mut client) = systemd::SystemdClient::connect() {
                    let _ = client.stop_unit(unit);
                }
                return Err(io::Error::other(format!(
                    "systemd scope {unit}: unexpected helper cgroup {other:?}"
                )));
            }
        };

        Ok(Self {
            unit: unit.to_owned(),
            cgroup_path,
            child,
            stdin,
            committed: false,
        })
    }

    pub fn cgroup_path(&self) -> &str {
        &self.cgroup_path
    }

    /// Commits the scope after the container/holder has cloned into it:
    /// terminates and reaps the helper process, then writes exact `pids.max`
    /// if configured.
    pub fn commit(mut self, pids_max: u32) {
        self.committed = true;
        self.reap_helper();
        if pids_max > 0 {
            let pids_file = format!("/sys/fs/cgroup{}/pids.max", self.cgroup_path);
            let _ = std::fs::write(&pids_file, pids_max.to_string());
        }
    }

    fn reap_helper(&mut self) {
        drop(self.stdin.take());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ScopeGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.reap_helper();
            if let Ok(mut client) = systemd::SystemdClient::connect() {
                let _ = client.stop_unit(&self.unit);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn read_proc_cgroup_v2(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let p = rest.trim();
            if p.starts_with('/') {
                return Some(p.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_to_cgroup_path_expands_hierarchy_and_rejects_bad_names() {
        assert_eq!(slice_to_cgroup_path("kiri.slice").unwrap(), "/kiri.slice");
        assert_eq!(slice_to_cgroup_path("kiri-pods.slice").unwrap(), "/kiri.slice/kiri-pods.slice");
        assert_eq!(
            slice_to_cgroup_path("kubepods-burstable-pod1a2b_3c4d.slice").unwrap(),
            "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1a2b_3c4d.slice"
        );
        for bad in ["", ".slice", "kiri", "-a.slice", "a-.slice", "a--b.slice", "../x.slice", "a/b.slice"] {
            assert!(slice_to_cgroup_path(bad).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn parse_systemd_slice_handles_kubelet_and_crictl_forms() {
        assert_eq!(
            parse_systemd_slice("").unwrap(),
            ("kiri-pods.slice".into(), "/kiri.slice/kiri-pods.slice".into())
        );
        assert_eq!(
            parse_systemd_slice("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc.slice").unwrap(),
            (
                "kubepods-burstable-podabc.slice".into(),
                "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc.slice".into()
            )
        );
        assert_eq!(
            parse_systemd_slice("kubepods-besteffort-podxyz.slice").unwrap(),
            (
                "kubepods-besteffort-podxyz.slice".into(),
                "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podxyz.slice".into()
            )
        );
        assert_eq!(
            parse_systemd_slice("kubepods-burstable.slice:cri-containerd:1234").unwrap(),
            (
                "kubepods-burstable.slice".into(),
                "/kubepods.slice/kubepods-burstable.slice".into()
            )
        );
        assert_eq!(
            parse_systemd_slice("/kiri-pods/restart-test").unwrap(),
            ("kiri-pods.slice".into(), "/kiri.slice/kiri-pods.slice".into())
        );
        assert!(parse_systemd_slice("/kubepods/../etc").is_err());
    }

    #[test]
    fn slice_for_container_separates_cri_pods_from_docker_containers() {
        assert_eq!(slice_for_container("", true), "kiri-pods.slice");
        assert_eq!(slice_for_container("", false), "kiri.slice");
        assert_eq!(slice_for_container("/kiri-pods/test", true), "kiri-pods.slice");
        assert_eq!(slice_for_container("/custom/cgroup", false), "kiri.slice");
        assert_eq!(
            slice_for_container("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice", true),
            "kubepods-burstable-pod1.slice"
        );
        assert_eq!(slice_for_container("custom.slice", false), "custom.slice");
    }

    #[test]
    fn rejects_reserved_and_mismatched_systemd_slices() {
        for bad in [
            "system.slice",
            "system-sshd.slice",
            "user.slice",
            "user-1000.slice",
            "init.slice",
            "foo@bar.slice",
            "/system.slice",
            "/wrong/kubepods.slice",
        ] {
            assert!(parse_systemd_slice(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}

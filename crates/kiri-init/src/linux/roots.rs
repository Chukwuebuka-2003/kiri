//! Containers' root filesystems: one overlay mount per container, shared by
//! everything that needs it at once (the container while it runs, `docker
//! cp`, export) and unmounted when the last of them lets go.
//!
//! Two overlay mounts of one writable layer at the same time are undefined
//! behaviour to the kernel, and a copy into a stopped container used to make
//! its own while the container started (#227). Only the agent mounts roots;
//! a copy child asks it for one (see `copy`). The agent is single-threaded,
//! so the table needs no lock.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use super::container::{self, Paths};
use super::sys;

#[derive(Debug, Default, PartialEq)]
struct Root {
    users: u32,
    /// Removed (`docker rm`, `--rm`) while in use: its files go with the
    /// last user.
    remove: bool,
    /// Unpacked layer hex digests mounted as lowerdirs for this root, kept
    /// safe from live `RetainLayers` until the mount goes away.
    layers: Vec<String>,
    /// SELinux `context=` mount label active on this overlay mount.
    mount_label: Option<String>,
}

/// What letting go of a root leaves to do.
#[derive(Debug, PartialEq)]
enum Left {
    InUse,
    Unmount { remove: bool },
}

#[derive(Default)]
struct Table(HashMap<PathBuf, Root>);

impl Table {
    /// True when this user must mount (or remount with a newly requested SELinux `mount_label`).
    fn take(&mut self, base: &Path, layers: &[&str], mount_label: Option<&str>) -> bool {
        let r = self.0.entry(base.to_owned()).or_default();
        r.users += 1;
        if r.users == 1 {
            r.layers = layers.iter().filter_map(|d| super::layers::hex(d).ok().map(str::to_owned)).collect();
            r.mount_label = mount_label.map(str::to_owned);
            true
        } else if mount_label.is_some() && r.mount_label.as_deref() != mount_label {
            r.mount_label = mount_label.map(str::to_owned);
            true
        } else {
            false
        }
    }

    /// Layer hex digests currently held by any active overlay mount.
    fn in_use_layers(&self) -> Vec<String> {
        self.0.values().filter(|r| r.users > 0).flat_map(|r| r.layers.iter().cloned()).collect()
    }

    /// One more user of a root already mounted; false if it isn't.
    fn hold(&mut self, base: &Path) -> bool {
        match self.0.get_mut(base) {
            Some(r) if r.users > 0 => {
                r.users += 1;
                true
            }
            _ => false,
        }
    }

    /// Undoes a `take` whose mount failed.
    fn forget(&mut self, base: &Path) {
        if let Some(r) = self.0.get_mut(base) {
            r.users = r.users.saturating_sub(1);
            if r.users == 0 && !r.remove {
                self.0.remove(base);
            }
        }
    }

    fn give(&mut self, base: &Path) -> Option<Left> {
        let r = self.0.get_mut(base)?;
        r.users = r.users.saturating_sub(1);
        if r.users > 0 {
            return Some(Left::InUse);
        }
        let remove = r.remove;
        self.0.remove(base);
        Some(Left::Unmount { remove })
    }

    /// True when nobody uses it and its files can go now.
    fn doom(&mut self, base: &Path) -> bool {
        match self.0.get_mut(base) {
            Some(r) if r.users > 0 => {
                r.remove = true;
                false
            }
            _ => {
                self.0.remove(base);
                true
            }
        }
    }
}

thread_local! {
    static TABLE: RefCell<Table> = RefCell::new(Table::default());
}

/// The container's mounted root, mounting it if nobody has yet.
/// When `writable` is true (containers without `--read-only`), refuses a
/// read-only / `emergency_ro` upper filesystem or read-only overlay fallback.
pub fn acquire(paths: &Paths, id: &str, layers: &[&str], writable: bool) -> io::Result<PathBuf> {
    acquire_opts_labeled(paths, id, layers, writable, false, None)
}

/// As [`acquire`], with `volatile` set for ephemeral single-shot build `RUN`
/// steps whose upper layer is synced once at build commit rather than on every
/// in-step `fsync`.
#[allow(dead_code)]
pub fn acquire_opts(paths: &Paths, id: &str, layers: &[&str], writable: bool, volatile: bool) -> io::Result<PathBuf> {
    acquire_opts_labeled(paths, id, layers, writable, volatile, None)
}

/// As [`acquire_opts`], mounting the overlay with SELinux `context="<mount_label>"`
/// when `mount_label` is `Some`.
pub fn acquire_opts_labeled(
    paths: &Paths,
    id: &str,
    layers: &[&str],
    writable: bool,
    volatile: bool,
    mount_label: Option<&str>,
) -> io::Result<PathBuf> {
    acquire_opts_userns(paths, id, layers, writable, volatile, mount_label, None)
}

/// As [`acquire_opts_labeled`], optionally ID-mapping lower layers and chowning
/// `upper`/`work` for a pod user namespace `(userns_fd, host_uid_0, host_gid_0)`.
pub fn acquire_opts_userns(
    paths: &Paths,
    id: &str,
    layers: &[&str],
    writable: bool,
    volatile: bool,
    mount_label: Option<&str>,
    userns: Option<(std::os::fd::RawFd, u32, u32)>,
) -> io::Result<PathBuf> {
    container::valid_id(id)?;
    let base = paths.containers.join(id);
    if !TABLE.with_borrow_mut(|t| t.take(&base, layers, mount_label)) {
        let rootfs = base.join("rootfs");
        if writable
            && let Err(e) = container::ensure_writable_rootfs(&base, &rootfs)
        {
            release(&base);
            return Err(e);
        }
        return Ok(rootfs);
    }
    container::mount_rootfs_opts_userns(paths, id, layers, writable, volatile, mount_label, userns)
        .inspect_err(|_| TABLE.with_borrow_mut(|t| t.forget(&base)))
}

/// Layer hex digests currently held by any active overlay mount.
pub fn in_use_layers() -> Vec<String> {
    TABLE.with_borrow(Table::in_use_layers)
}

/// Non-blocking table reservation for keeper-side roots helpers (Piece 3o-1).
/// Returns `true` when the helper must mount (or remount with a new SELinux
/// label), and `false` when the root is already mounted. Performs no disk I/O.
pub fn reserve(base: &Path, layers: &[&str], mount_label: Option<&str>) -> bool {
    TABLE.with_borrow_mut(|t| t.take(base, layers, mount_label))
}

/// Undoes a [`reserve`] whose helper mount failed. Performs no disk I/O.
pub fn forget(base: &Path) {
    TABLE.with_borrow_mut(|t| t.forget(base));
}

/// Non-blocking release for keeper-side roots helpers (Piece 3o-1).
/// Returns `Some(remove)` when the last user released the root and a roots
/// helper must unmount it (and delete its files if `remove` is true).
pub fn give_deferred(base: &Path) -> Option<bool> {
    match TABLE.with_borrow_mut(|t| t.give(base)) {
        Some(Left::Unmount { remove }) => Some(remove),
        None | Some(Left::InUse) => None,
    }
}

/// Non-blocking removal mark for keeper-side roots helpers (Piece 3o-1).
/// Returns `true` when nobody currently uses the root so a roots helper can
/// unmount and remove it immediately; returns `false` when in use (deferred
/// until the last user releases it).
pub fn doom_deferred(base: &Path) -> bool {
    TABLE.with_borrow_mut(|t| t.doom(base))
}

/// Holds a root that is mounted now (a running container's), for a copy
/// into it; an error when it isn't mounted.
pub fn hold(paths: &Paths, id: &str) -> io::Result<PathBuf> {
    container::valid_id(id)?;
    let base = paths.containers.join(id);
    if TABLE.with_borrow_mut(|t| t.hold(&base)) {
        Ok(base.join("rootfs"))
    } else {
        Err(io::Error::new(io::ErrorKind::NotFound, "not mounted"))
    }
}

/// One user is done with the root at `<containers>/<id>`; the last one
/// unmounts it, and deletes the container's files if it was removed.
pub fn release(base: &Path) {
    match TABLE.with_borrow_mut(|t| t.give(base)) {
        None | Some(Left::InUse) => {}
        Some(Left::Unmount { remove }) => {
            unmount(&base.join("rootfs"));
            if remove {
                super::stepmounts::unmount_all(base);
                super::rmtree::remove_member_until(
                    base,
                    std::time::Instant::now() + super::rmtree::CONTAINER_INLINE_BUDGET,
                );
            }
        }
    }
}

/// Deletes a container's files now, or when the last user of its root lets
/// go.
pub fn remove(base: &Path) {
    remove_until(base, std::time::Instant::now() + super::rmtree::CONTAINER_INLINE_BUDGET);
}

/// Like [`remove`], sharing `deadline` across a batch `Retain` pass.
pub fn remove_until(base: &Path, deadline: std::time::Instant) {
    if TABLE.with_borrow_mut(|t| t.doom(base)) {
        let _ = sys::umount_lazy(&base.join("rootfs"));
        let _ = sys::umount_lazy(&base.join("id-layers"));
        // A build step's own mounts (overlays of layers, a secret's tmpfs).
        super::stepmounts::unmount_all(base);
        super::rmtree::remove_member_until(base, deadline);
    }
}

/// Unmounts at once when nothing holds the mount, so the next mount of the
/// same layer never overlaps one still being let go; lazily otherwise.
pub(super) fn unmount(rootfs: &Path) {
    let Ok(t) = sys::cstr(rootfs) else { return };
    // SAFETY: `t` is a valid NUL-terminated string.
    if unsafe { libc::umount2(t.as_ptr(), 0) } != 0 {
        let _ = sys::umount_lazy(rootfs);
    }
    if let Some(base) = rootfs.parent() {
        let id_layers = base.join("id-layers");
        if id_layers.exists() {
            if let Ok(c) = sys::cstr(&id_layers)
                && unsafe { libc::umount2(c.as_ptr(), 0) } != 0
            {
                let _ = sys::umount_lazy(&id_layers);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Left, Table};
    use std::path::Path;

    #[test]
    fn the_first_user_mounts_and_the_last_unmounts() {
        let (mut t, a) = (Table::default(), Path::new("/c/a"));
        assert!(t.take(a, &[], None), "the container starts: it mounts");
        assert!(!t.take(a, &[], None), "a copy meanwhile uses the same mount");
        assert_eq!(t.give(a), Some(Left::InUse), "the copy ends: still running");
        assert_eq!(t.give(a), Some(Left::Unmount { remove: false }), "the container exits");
        assert_eq!(t.give(a), None, "nothing left to let go");
        assert!(t.take(a, &[], None), "a later start mounts again");
    }

    #[test]
    fn a_root_removed_in_use_goes_with_its_last_user() {
        let (mut t, a) = (Table::default(), Path::new("/c/a"));
        assert!(t.doom(a), "not in use: removed now");
        t.take(a, &[], None);
        t.take(a, &[], None);
        assert!(!t.doom(a));
        assert_eq!(t.give(a), Some(Left::InUse));
        assert_eq!(t.give(a), Some(Left::Unmount { remove: true }));
    }

    #[test]
    fn a_copy_into_a_running_container_keeps_its_root_past_a_restart() {
        let (mut t, a) = (Table::default(), Path::new("/c/a"));
        assert!(!t.hold(a), "nothing mounted: nothing to hold");
        t.take(a, &[], None);
        assert!(t.hold(a));
        assert_eq!(t.give(a), Some(Left::InUse), "the container exits: the copy still writes");
        assert!(!t.take(a, &[], None), "the restart shares it instead of mounting again");
        assert_eq!(t.give(a), Some(Left::InUse));
        assert_eq!(t.give(a), Some(Left::Unmount { remove: false }));
    }

    #[test]
    fn a_failed_mount_is_not_counted() {
        let (mut t, a) = (Table::default(), Path::new("/c/a"));
        assert!(t.take(a, &[], None));
        t.forget(a);
        assert!(t.take(a, &[], None), "the next user mounts");
    }

    #[test]
    fn in_use_layers_tracks_mounted_roots_until_release() {
        let (mut t, a) = (Table::default(), Path::new("/c/a"));
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let d1 = format!("sha256:{h1}");
        let d2 = format!("sha256:{h2}");
        assert!(t.in_use_layers().is_empty());
        assert!(t.take(a, &[d1.as_str(), d2.as_str()], Some("system_u:object_r:container_file_t:s0:c1,c2")));
        assert_eq!(t.in_use_layers(), vec![h1.clone(), h2.clone()]);
        // A second user with `None` (e.g. docker cp) shares the labeled mount.
        assert!(!t.take(a, &[], None));
        assert_eq!(t.give(a), Some(Left::InUse));
        assert_eq!(t.in_use_layers(), vec![h1, h2]);
        assert_eq!(t.give(a), Some(Left::Unmount { remove: false }));
        assert!(t.in_use_layers().is_empty());
        // If mounted unlabeled first (docker cp on stopped container) and then acquired with Some(lbl), remounts.
        assert!(t.take(a, &[d1.as_str()], None));
        assert!(t.take(a, &[d1.as_str()], Some("system_u:object_r:container_file_t:s0:c1,c2")));
        assert_eq!(t.give(a), Some(Left::InUse));
        assert_eq!(t.give(a), Some(Left::Unmount { remove: false }));
        // A failed mount drops its layers too.
        assert!(t.take(a, &[d1.as_str()], None));
        t.forget(a);
        assert!(t.in_use_layers().is_empty());
    }
}

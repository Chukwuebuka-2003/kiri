//! AppArmor for CRI containers. The container's `apparmor` profile, or the
//! deprecated `apparmor_profile` string when that is unset, read as
//! containerd reads them (`internal/cri/sputil/apparmor_linux.go`), becomes
//! the engine's `apparmor=` option. The engine applies it at the start and
//! to every exec, as it does for Docker's containers (`daemon/apparmor.rs`).
//!
//! - RuntimeDefault (or nothing): Kiri's `kiri-default`, which the engine
//!   loads when it starts, where containerd generates and loads
//!   `cri-containerd.apparmor.d` and CRI-O `crio-default`. A privileged
//!   container gets no profile, as with containerd.
//! - Unconfined: no profile.
//! - Localhost: a profile the host's administrator loaded, by name (a
//!   `localhost/` prefix is dropped). Refused at create when the kernel has
//!   no such profile. A privileged container gets it too, as with
//!   containerd (CRI-O gives a privileged container none).
//! - A host where containers get no profiles: no AppArmor (Fedora, the
//!   macOS and Windows VM), or an engine that may not load policy. Nothing
//!   is applied, and a Localhost profile is refused rather than ignored.
//!   containerd 2 refuses an explicit RuntimeDefault there too.
//!
//! The pod's own `apparmor` field is not read, as with containerd: the
//! holder runs under the engine's default.

use kiri_api_proto::runtime::v1 as pb;
use tonic::Status;

use crate::daemon::apparmor::{self as aa, Host};

/// What a container's security context asks of AppArmor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Want {
    RuntimeDefault,
    Unconfined,
    Localhost(String),
}

const LOCALHOST: &str = "localhost/";

/// The structured field when set, else the deprecated string, with
/// containerd's rules: an empty string, `runtime/default` and
/// `docker/default` are the runtime's default, `localhost/<name>` a loaded
/// profile, and a `localhost_ref` only goes with a Localhost profile.
pub fn want(p: Option<&pb::SecurityProfile>, legacy: &str) -> Result<Want, String> {
    use pb::security_profile::ProfileType as T;
    let Some(p) = p else {
        return match legacy {
            "" | "runtime/default" | "docker/default" => Ok(Want::RuntimeDefault),
            "unconfined" => Ok(Want::Unconfined),
            l => l.strip_prefix(LOCALHOST).map(|n| Want::Localhost(n.to_owned())).ok_or_else(|| {
                format!("apparmor profile {l:?}: unknown (runtime/default, unconfined or localhost/<name>)")
            }),
        };
    };
    match T::try_from(p.profile_type) {
        Ok(T::Localhost) => Ok(Want::Localhost(p.localhost_ref.strip_prefix(LOCALHOST).unwrap_or(&p.localhost_ref).to_owned())),
        Ok(_) if !p.localhost_ref.is_empty() => Err("apparmor: localhost_ref is only for a Localhost profile".into()),
        Ok(T::RuntimeDefault) => Ok(Want::RuntimeDefault),
        Ok(T::Unconfined) => Ok(Want::Unconfined),
        Err(_) => Err(format!("apparmor: unknown profile type {}", p.profile_type)),
    }
}

/// Why a host that confines nothing cannot apply a Localhost profile.
fn cannot_apply(host: &Host) -> String {
    match host {
        Host::NoPermission(why) => format!("AppArmor is enabled on this host, but Kiri may not apply profiles here ({why})"),
        _ if cfg!(target_os = "linux") => "AppArmor is not enabled on this host".into(),
        _ => "Kiri's kernel has no AppArmor".into(),
    }
}

/// The engine's `apparmor=` value for `want`: a profile name, `unconfined`,
/// or empty where the host confines nothing (the engine then applies none).
/// `loaded` says whether the kernel has a profile of that name.
pub fn engine_opt(want: &Want, privileged: bool, host: &Host, loaded: impl Fn(&str) -> bool) -> Result<String, String> {
    if let Want::Localhost(name) = want {
        if name.is_empty() || name.len() > 255 || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("apparmor profile {name:?}: not a profile name"));
        }
        if !host.confines() {
            return Err(format!("apparmor profile {name:?}: {}, so a Localhost profile cannot be applied", cannot_apply(host)));
        }
    }
    if !host.confines() {
        return Ok(String::new());
    }
    match want {
        Want::Unconfined => Ok("unconfined".into()),
        Want::RuntimeDefault if privileged => Ok("unconfined".into()),
        Want::RuntimeDefault => match host {
            Host::Failed(why) => Err(format!("{why}; a container with an Unconfined AppArmor profile still starts")),
            _ => Ok(aa::DEFAULT_PROFILE.into()),
        },
        Want::Localhost(name) if loaded(name) => Ok(name.clone()),
        Want::Localhost(name) => Err(format!("apparmor profile {name:?} is not loaded on this host (load it with apparmor_parser first)")),
    }
}

/// [`engine_opt`] for a container's security context, on this host.
#[allow(clippy::result_large_err)]
pub fn container_opt(sc: Option<&pb::LinuxContainerSecurityContext>, privileged: bool) -> Result<String, Status> {
    #[allow(deprecated)]
    let legacy = sc.map_or("", |s| s.apparmor_profile.as_str());
    let w = want(sc.and_then(|s| s.apparmor.as_ref()), legacy).map_err(Status::invalid_argument)?;
    engine_opt(&w, privileged, aa::host(), |n| aa::listed(&aa::loaded_profiles(), n)).map_err(Status::invalid_argument)
}

/// The profile the OCI spec names (`process.apparmorProfile`, as
/// containerd's shows it) for an engine value; none for `unconfined`.
pub fn spec_profile(opt: &str) -> Option<&str> {
    (!opt.is_empty() && opt != "unconfined").then_some(opt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::security_profile::ProfileType as T;

    fn sp(t: T, r: &str) -> pb::SecurityProfile {
        pb::SecurityProfile { profile_type: t as i32, localhost_ref: r.into() }
    }

    #[test]
    fn the_fields_are_read_as_containerd_reads_them() {
        let local = |n: &str| Ok(Want::Localhost(n.into()));
        // The deprecated string.
        for s in ["", "runtime/default", "docker/default"] {
            assert_eq!(want(None, s), Ok(Want::RuntimeDefault), "{s}");
        }
        assert_eq!(want(None, "unconfined"), Ok(Want::Unconfined));
        assert_eq!(want(None, "localhost/deny-write"), local("deny-write"));
        assert!(want(None, "deny-write").unwrap_err().contains("unknown"), "a name needs localhost/");
        // The structured field, which wins over the string.
        assert_eq!(want(Some(&sp(T::RuntimeDefault, "")), "unconfined"), Ok(Want::RuntimeDefault));
        assert_eq!(want(Some(&sp(T::Unconfined, "")), "localhost/x"), Ok(Want::Unconfined));
        assert_eq!(want(Some(&sp(T::Localhost, "deny-write")), "localhost/non-existent"), local("deny-write"));
        assert_eq!(want(Some(&sp(T::Localhost, "localhost/deny-write")), ""), local("deny-write"), "the prefix is dropped, as the kubelet's older form has it");
        assert!(want(Some(&sp(T::RuntimeDefault, "x")), "").unwrap_err().contains("localhost_ref"));
        assert!(want(Some(&sp(T::Unconfined, "x")), "").is_err());
        let odd = pb::SecurityProfile { profile_type: 7, localhost_ref: String::new() };
        assert!(want(Some(&odd), "").unwrap_err().contains("unknown profile type"));
    }

    #[test]
    fn what_the_engine_is_asked_for_on_a_host_with_apparmor() {
        let loaded = |n: &str| n == "deny-write" || n == "kiri-default";
        let opt = |w: Want, privileged: bool| engine_opt(&w, privileged, &Host::Loaded, loaded);
        assert_eq!(opt(Want::RuntimeDefault, false), Ok("kiri-default".into()));
        assert_eq!(opt(Want::RuntimeDefault, true), Ok("unconfined".into()), "privileged: no profile, as with containerd");
        assert_eq!(opt(Want::Unconfined, false), Ok("unconfined".into()));
        assert_eq!(opt(Want::Localhost("deny-write".into()), false), Ok("deny-write".into()));
        assert_eq!(opt(Want::Localhost("deny-write".into()), true), Ok("deny-write".into()), "privileged keeps a Localhost profile, as with containerd");
        let e = opt(Want::Localhost("non-existent-profile".into()), false).unwrap_err();
        assert!(e.contains("\"non-existent-profile\" is not loaded"), "{e}");
        for bad in ["", "two words", "a\tb", &"x".repeat(256)] {
            assert!(opt(Want::Localhost(bad.into()), false).unwrap_err().contains("not a profile name"), "{bad:?}");
        }
        // Kiri's profile failed to load: only what needs it is refused.
        let failed = Host::Failed("no apparmor_parser".into());
        let e = engine_opt(&Want::RuntimeDefault, false, &failed, loaded).unwrap_err();
        assert!(e.contains("no apparmor_parser") && e.contains("Unconfined"), "{e}");
        assert_eq!(engine_opt(&Want::RuntimeDefault, true, &failed, loaded), Ok("unconfined".into()));
        assert_eq!(engine_opt(&Want::Unconfined, false, &failed, loaded), Ok("unconfined".into()));
        assert_eq!(engine_opt(&Want::Localhost("deny-write".into()), false, &failed, loaded), Ok("deny-write".into()));
    }

    #[test]
    fn a_host_that_confines_nothing_refuses_only_a_localhost_profile() {
        let all = |_: &str| true;
        for host in [Host::Absent, Host::NoPermission("the engine runs in a user namespace".into())] {
            for w in [Want::RuntimeDefault, Want::Unconfined] {
                assert_eq!(engine_opt(&w, false, &host, all), Ok(String::new()), "{host:?} {w:?}");
                assert_eq!(engine_opt(&w, true, &host, all), Ok(String::new()), "{host:?} {w:?}");
            }
            let e = engine_opt(&Want::Localhost("deny-write".into()), false, &host, all).unwrap_err();
            assert!(e.contains("\"deny-write\"") && e.contains("cannot be applied"), "{e}");
        }
        let e = engine_opt(&Want::Localhost("p".into()), false, &Host::NoPermission("no CAP_MAC_ADMIN".into()), all).unwrap_err();
        assert!(e.contains("no CAP_MAC_ADMIN"), "{e}");
        let e = engine_opt(&Want::Localhost("p".into()), false, &Host::Absent, all).unwrap_err();
        let host_says = if cfg!(target_os = "linux") { "AppArmor is not enabled on this host" } else { "Kiri's kernel has no AppArmor" };
        assert!(e.contains(host_says), "{e}");
    }

    /// Through the container config: the tests' host has no AppArmor
    /// (`init` never ran), so a Localhost profile is refused at create
    /// and everything else is left to the engine.
    #[test]
    fn a_container_config_on_a_host_without_apparmor() {
        #[allow(deprecated)]
        let sc = |a: Option<pb::SecurityProfile>, legacy: &str| pb::LinuxContainerSecurityContext { apparmor: a, apparmor_profile: legacy.into(), ..Default::default() };
        assert_eq!(container_opt(None, false).unwrap(), "");
        assert_eq!(container_opt(Some(&sc(Some(sp(T::RuntimeDefault, "")), "")), false).unwrap(), "");
        assert_eq!(container_opt(Some(&sc(None, "unconfined")), true).unwrap(), "");
        let e = container_opt(Some(&sc(Some(sp(T::Localhost, "deny-write")), "")), false).unwrap_err();
        assert_eq!(e.code(), tonic::Code::InvalidArgument);
        assert!(e.message().contains("cannot be applied"), "{}", e.message());
        assert!(container_opt(Some(&sc(None, "localhost/deny-write")), false).is_err());
        assert!(container_opt(Some(&sc(None, "bogus")), false).is_err());
        assert_eq!(spec_profile("deny-write"), Some("deny-write"));
        assert_eq!(spec_profile("unconfined"), None);
        assert_eq!(spec_profile(""), None);
    }
}

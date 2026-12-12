# Kiri on a Linux host as an RPM: `kiri` (headless engine + docker CLI, Compose,
# buildx) or `kiri-lite` (engine only), chosen by packaging/linux/build.sh
# through kiri_name and with_cli. Static (musl) binaries: no runtime
# dependencies, no debuginfo. The optional desktop window ships separately in
# `kiri-ui` (packaging/linux/rpm/kiri-ui.spec).
%global debug_package %{nil}
%global __strip /bin/true
%global __brp_mangle_shebangs %{nil}

Name:           %{kiri_name}
Version:        %{kiri_version}
Release:        1%{?dist}
Summary:        Tiny, fast container runtime (Docker API)%{!?with_cli:, engine only}
License:        Apache-2.0
URL:            https://runkiri.com
Source0:        kiri
Source1:        kiri-init
Source2:        kiri.service
Source3:        LICENSE
Source4:        NOTICE
Source18:       dev.kiri.host-access.policy
Source20:       kiri-nm.conf
%if 0%{?with_forge}
Source21:       kiri-forge
%endif
%if 0%{?with_cli}
Source5:        docker
Source6:        docker-compose
Source7:        docker-buildx
Source8:        docker-wrapper
Conflicts:      kiri-lite
%else
Conflicts:      kiri
%endif
Provides:       kiri-engine = %{version}-%{release}
Suggests:       kiri-ui
BuildArch:      %{kiri_arch}
# Static binaries: nothing to find by scanning them.
AutoReq:        no
# On a host with AppArmor enabled (openSUSE), the engine loads its container
# profile with apparmor_parser; on SELinux hosts (Fedora, RHEL, Rocky, Alma),
# container-selinux provides container_t and container_file_t.
Suggests:       apparmor-parser
Recommends:     container-selinux
Requires(pre):  shadow-utils
%if 0%{?with_cli}
Requires(post): %{_sbindir}/update-alternatives
Requires(preun): %{_sbindir}/update-alternatives
Requires(posttrans): %{_sbindir}/update-alternatives
%endif

%description
Kiri runs containers on this machine's kernel and speaks the Docker API on
/run/kiri/docker.sock for users in the kiri group (and at
/var/run/docker.sock while no Docker engine has it). No VM, no daemon other
than kiri itself. Members of the kiri group can run containers as root on
this machine; treat it like the docker group.
%if 0%{?with_cli}
This package is headless by default and brings the docker CLI, Compose and
buildx with it, as Kiri.app does on the Mac: `docker run` works right after
installing. A docker CLI from another package keeps precedence on PATH. For
the optional desktop window (`kiri ui`), install `kiri-ui`.
%else
Engine only: point any docker CLI at it with
  docker context create kiri --docker host=unix:///run/kiri/docker.sock
%endif

%prep

%build

%install
install -D -m 755 %{SOURCE0} %{buildroot}%{_bindir}/kiri
install -D -m 755 %{SOURCE1} %{buildroot}%{_bindir}/kiri-init
%if 0%{?with_forge}
install -D -m 755 %{SOURCE21} %{buildroot}%{_bindir}/kiri-forge
%else
ln -sf kiri %{buildroot}%{_bindir}/kiri-forge
%endif
ln -sf kiri-forge %{buildroot}%{_bindir}/kfg
install -D -m 644 %{SOURCE2} %{buildroot}%{_unitdir}/kiri.service
install -D -m 644 %{SOURCE3} %{buildroot}%{_licensedir}/%{name}/LICENSE
install -D -m 644 %{SOURCE4} %{buildroot}%{_licensedir}/%{name}/NOTICE
install -D -m 644 %{SOURCE18} %{buildroot}%{_datadir}/polkit-1/actions/dev.kiri.host-access.policy
install -D -m 644 %{SOURCE20} %{buildroot}%{_prefix}/lib/NetworkManager/conf.d/kiri.conf
%if 0%{?with_cli}
install -D -m 755 %{SOURCE5} %{buildroot}/usr/libexec/kiri/bin/docker
install -D -m 755 %{SOURCE8} %{buildroot}/usr/libexec/kiri/docker
install -D -m 755 %{SOURCE6} %{buildroot}/usr/libexec/kiri/cli-plugins/docker-compose
install -D -m 755 %{SOURCE7} %{buildroot}/usr/libexec/kiri/cli-plugins/docker-buildx
%endif

%pre
getent group kiri >/dev/null || groupadd --system kiri
exit 0

%post
# Label kiri and kiri-init as container_runtime_exec_t on SELinux hosts with
# container-selinux so systemd launches kiri.service in container_runtime_t
# (matching containerd, crio, runc, and podman and permitting spc_t transitions
# for privileged pods). Guarded so installroots or hosts without container-selinux
# never fail.
if [ -e /sys/fs/selinux/enforce ]; then
  if command -v semanage >/dev/null 2>&1; then
    (semanage fcontext -a -t container_runtime_exec_t '/usr/bin/kiri(-init)?' 2>/dev/null \
      || semanage fcontext -m -t container_runtime_exec_t '/usr/bin/kiri(-init)?' 2>/dev/null) || :
    restorecon -F /usr/bin/kiri /usr/bin/kiri-init >/dev/null 2>&1 || :
  elif command -v chcon >/dev/null 2>&1; then
    chcon -t container_runtime_exec_t /usr/bin/kiri /usr/bin/kiri-init >/dev/null 2>&1 || :
  fi
fi
# NetworkManager reads conf.d when it starts or is told to: without this,
# kiri.conf there would wait for the next boot. Guarded so installroots and
# containers without a live NetworkManager don't block on D-Bus.
if [ -d /run/systemd/system ] && systemctl is-active -q NetworkManager.service; then
  nmcli general reload conf >/dev/null 2>&1 || :
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  # Not started or enabled: it starts when someone sets Kiri up (the window's
  # Allow access, or `kiri host-access`). In node mode, check keeper protocols
  # first: same protocol restarts daemon (pods survive); protocol bump leaves
  # the old Kiri running and prints drain steps (design.md K11 / Piece 3p).
  if [ "$1" -ge 2 ] && systemctl is-active -q kiri.service; then
    if grep -Eq '^[[:space:]]*node[[:space:]]*=[[:space:]]*true([[:space:]]|#|$)' /etc/kiri/cri.toml 2>/dev/null; then
      if /usr/bin/kiri keeper check >/dev/null 2>&1; then
        echo "Kiri is upgraded (node mode, compatible keeper protocol): restarting daemon (pods stay running)."
        rm -f /run/kiri-keeper/upgrade-pending 2>/dev/null || :
        systemctl try-restart kiri.service || echo "  The engine didn't restart: sudo systemctl restart kiri"
      else
        echo "Kiri is upgraded, but running pod keepers use a different protocol."
        echo "Leaving the existing Kiri running so pods stay up. Drain this node, then restart keepers:"
        echo "  kubectl drain <node> --ignore-daemonsets"
        echo "  sudo kiri keeper restart"
        mkdir -p /run/kiri-keeper 2>/dev/null || :
        printf 'upgrade_pending=1\n' > /run/kiri-keeper/upgrade-pending 2>/dev/null || :
      fi
    else
      echo "Kiri is upgraded: restarting the engine on the new version."
      systemctl try-restart kiri.service || echo "  The engine didn't restart: sudo systemctl restart kiri"
    fi
  fi
fi
# A `kiri` before /usr/bin on PATH runs instead of this package's.
for d in /usr/local/sbin /usr/local/bin; do
  if [ -e "$d/kiri" ] && [ "$(readlink -f "$d/kiri")" != /usr/bin/kiri ]; then
    echo "Warning: $d/kiri comes before /usr/bin/kiri on PATH, so it runs instead of this Kiri."
    echo "  If it's an older Kiri, remove it:  sudo rm $d/kiri"
  fi
done
%if 0%{?with_cli}
# Only a /usr/bin/docker that is absent or already an alternatives link; a
# real file, or a symlink another package or the administrator put there, is
# left alone: Kiri's CLI must not take over someone else's docker.
free=1
if [ -e /usr/bin/docker ] || [ -L /usr/bin/docker ]; then
  case "$(readlink /usr/bin/docker 2>/dev/null)" in /etc/alternatives/*) ;; *) free=0 ;; esac
fi
if [ "$free" = 1 ]; then
  %{_sbindir}/update-alternatives --install /usr/bin/docker docker /usr/libexec/kiri/docker 10 || :
  echo "Kiri is installed with its own docker CLI (docker, docker compose, docker buildx)."
else
  echo "Kiri is installed; /usr/bin/docker belongs to something else and stays. Kiri's CLI: /usr/libexec/kiri/docker"
fi
%else
echo "Kiri is installed (engine only). Point a docker CLI at it:"
echo "  docker context create kiri --docker host=unix:///run/kiri/docker.sock && docker context use kiri"
%endif
echo "To use it without sudo:  sudo kiri host-access \$USER   (or open Kiri, which sets it up)"
echo "Members of the kiri group can run containers as root on this machine; treat it like the docker group."
echo "While no Docker engine has /var/run/docker.sock, it leads to Kiri too (for Testcontainers, docker-py and other tools that ignore docker contexts)."
exit 0

%preun
if [ "$1" -eq 0 ]; then
  # Full package removal only ($1 == 0): stop pod keepers cleanly (with CNI DEL)
  # before stopping kiri.service. Upgrades ($1 >= 1) never stop keepers.
  if [ -x /usr/bin/kiri ]; then
    /usr/bin/kiri keeper stop >/dev/null 2>&1 || :
  fi
  if [ -d /run/systemd/system ]; then
    systemctl disable --now kiri.service >/dev/null 2>&1 || :
  fi
  # Everything else it runs: a window or kiri command still open.
  for sig in TERM KILL; do
    pkill -$sig -f '^/usr/lib/kiri/kiri-window( |$)' >/dev/null 2>&1 || :
    pkill -$sig -f '^(/usr)?/bin/kiri( |$)' >/dev/null 2>&1 || :
    [ "$sig" = KILL ] || sleep 1
  done
%if 0%{?with_cli}
  %{_sbindir}/update-alternatives --remove docker /usr/libexec/kiri/docker || :
  for p in docker-compose docker-buildx; do
    %{_sbindir}/update-alternatives --remove $p /usr/libexec/kiri/cli-plugins/$p || :
  done
%endif
fi
exit 0

%if 0%{?with_cli}
%posttrans
# Compose and buildx into /usr/lib/docker/cli-plugins where the slot is free
# and Docker's own copy isn't in another of the CLI's plugin folders; else
# Kiri's link goes and Docker's copy is used. In %posttrans because an
# upgrade from a Kiri that put real files there erases them only after %post;
# again whenever another package changes Docker's plugin folders.
mkdir -p /usr/lib/docker/cli-plugins
for p in docker-compose docker-buildx; do
  l=/usr/lib/docker/cli-plugins/$p
  theirs=
  for d in /usr/local/lib/docker/cli-plugins /usr/local/libexec/docker/cli-plugins /usr/libexec/docker/cli-plugins; do
    [ -e $d/$p ] && theirs=1
  done
  if [ -z "$theirs" ] && { [ ! -e $l ] && [ ! -L $l ] || readlink $l 2>/dev/null | grep -q '^/etc/alternatives/'; }; then
    %{_sbindir}/update-alternatives --install $l $p /usr/libexec/kiri/cli-plugins/$p 10 || :
  elif %{_sbindir}/update-alternatives --display $p 2>/dev/null | grep -q "^/usr/libexec/kiri/cli-plugins/$p "; then
    %{_sbindir}/update-alternatives --remove $p /usr/libexec/kiri/cli-plugins/$p || :
  fi
done
exit 0

%filetriggerin -- /usr/lib/docker/cli-plugins /usr/libexec/docker/cli-plugins /usr/local/lib/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
mkdir -p /usr/lib/docker/cli-plugins
for p in docker-compose docker-buildx; do
  l=/usr/lib/docker/cli-plugins/$p
  theirs=
  for d in /usr/local/lib/docker/cli-plugins /usr/local/libexec/docker/cli-plugins /usr/libexec/docker/cli-plugins; do
    [ -e $d/$p ] && theirs=1
  done
  if [ -z "$theirs" ] && { [ ! -e $l ] && [ ! -L $l ] || readlink $l 2>/dev/null | grep -q '^/etc/alternatives/'; }; then
    %{_sbindir}/update-alternatives --install $l $p /usr/libexec/kiri/cli-plugins/$p 10 || :
  elif %{_sbindir}/update-alternatives --display $p 2>/dev/null | grep -q "^/usr/libexec/kiri/cli-plugins/$p "; then
    %{_sbindir}/update-alternatives --remove $p /usr/libexec/kiri/cli-plugins/$p || :
  fi
done
exit 0

%filetriggerpostun -- /usr/lib/docker/cli-plugins /usr/libexec/docker/cli-plugins /usr/local/lib/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
mkdir -p /usr/lib/docker/cli-plugins
for p in docker-compose docker-buildx; do
  l=/usr/lib/docker/cli-plugins/$p
  theirs=
  for d in /usr/local/lib/docker/cli-plugins /usr/local/libexec/docker/cli-plugins /usr/libexec/docker/cli-plugins; do
    [ -e $d/$p ] && theirs=1
  done
  if [ -z "$theirs" ] && { [ ! -e $l ] && [ ! -L $l ] || readlink $l 2>/dev/null | grep -q '^/etc/alternatives/'; }; then
    %{_sbindir}/update-alternatives --install $l $p /usr/libexec/kiri/cli-plugins/$p 10 || :
  elif %{_sbindir}/update-alternatives --display $p 2>/dev/null | grep -q "^/usr/libexec/kiri/cli-plugins/$p "; then
    %{_sbindir}/update-alternatives --remove $p /usr/libexec/kiri/cli-plugins/$p || :
  fi
done
exit 0
%endif

%postun
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi
# On removal, NetworkManager forgets kiri.conf now rather than at the next boot.
if [ "$1" -eq 0 ]; then
  if [ -d /run/systemd/system ] && systemctl is-active -q NetworkManager.service; then
    nmcli general reload conf >/dev/null 2>&1 || :
  fi
fi
if [ "$1" -eq 0 ]; then
  if [ -e /sys/fs/selinux/enforce ] && command -v semanage >/dev/null 2>&1; then
    semanage fcontext -d '/usr/bin/kiri(-init)?' >/dev/null 2>&1 || :
  fi
  echo "Kiri is removed; its images, containers and volumes stay in /var/lib/kiri"
fi
exit 0

%files
%license %{_licensedir}/%{name}/LICENSE
%license %{_licensedir}/%{name}/NOTICE
%{_bindir}/kiri
%{_bindir}/kiri-init
%{_bindir}/kiri-forge
%{_bindir}/kfg
%{_unitdir}/kiri.service
%{_datadir}/polkit-1/actions/dev.kiri.host-access.policy
%{_prefix}/lib/NetworkManager/conf.d/kiri.conf
%if 0%{?with_cli}
%dir /usr/libexec/kiri
%dir /usr/libexec/kiri/bin
/usr/libexec/kiri/bin/docker
/usr/libexec/kiri/docker
%dir /usr/libexec/kiri/cli-plugins
/usr/libexec/kiri/cli-plugins/docker-compose
/usr/libexec/kiri/cli-plugins/docker-buildx
%endif

%changelog
* Sun Oct 25 2026 Kiri <kiri@canestack.com> - %{kiri_version}-1
- Packaged from the static Linux build

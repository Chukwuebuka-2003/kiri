#!/bin/bash
# Checks the packages build.sh made, without touching this machine's own Kiri:
#   DOCKER_HOST=unix:///run/kiri/docker.sock packaging/linux/test.sh <outdir> [docker CLI] [static docker CLI dir]
# Needs any Docker-compatible engine (Kiri itself works) and, for the package
# listings, dpkg-deb and rpm on this machine.
# For each of kiri-lite and kiri:
# 1. lists the .deb and .rpm and their scripts;
# 2. in a privileged Ubuntu container: installs the .deb, starts the engine the
#    way the unit would (no systemd there), runs a container through it (the
#    full package with its own docker on PATH; lite with the static CLI dir
#    given as the 3rd argument), then removes and purges the package;
# 3. in a Fedora container: installs, verifies and removes the .rpm.
# Exit status is the number of failed checks.
set -u
out=$(cd "$1" && pwd) docker=${2:-docker} clidir=${3:-}
fail=0
# Scratch files of this run's own, not fixed names in /tmp another user could plant.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ok() { echo "  [ok]   $1"; }
bad() { echo "  [FAIL] $1"; fail=$((fail + 1)); }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
step() { # container name command
  if $docker exec "$1" bash -c "$3" >"$tmp/step.log" 2>&1; then ok "$2"; else bad "$2"; sed 's/^/         /' "$tmp/step.log" | tail -5; fi
}

test_package() { # name full(0|1)
  local name=$1 full=$2
  local deb rpm; deb=$(ls "$out"/${name}_*.deb) rpm=$(ls "$out"/${name}-[0-9]*.rpm)
  echo
  echo "#### $name"
  echo "== packages"
  dpkg-deb -I "$deb" | sed -n '2,9p' | sed 's/^/     /'
  check "deb lists kiri, kiri-init, kiri-forge, kfg, unit, copyright" "dpkg-deb -c '$deb' | grep -q 'usr/bin/kiri$' && dpkg-deb -c '$deb' | grep -q usr/bin/kiri-init && dpkg-deb -c '$deb' | grep -q usr/bin/kiri-forge && dpkg-deb -c '$deb' | grep -q usr/bin/kfg && dpkg-deb -c '$deb' | grep -q lib/systemd/system/kiri.service && dpkg-deb -c '$deb' | grep -q usr/share/doc/$name/copyright"
  check "deb carries LICENSE and NOTICE" "dpkg-deb -c '$deb' | grep -q usr/share/doc/$name/LICENSE && dpkg-deb -c '$deb' | grep -q usr/share/doc/$name/NOTICE"
  if [ "$full" = 1 ]; then
    check "deb carries docker, compose, buildx" "dpkg-deb -c '$deb' | grep -q usr/libexec/kiri/bin/docker && dpkg-deb -c '$deb' | grep -q usr/libexec/kiri/cli-plugins/docker-compose && dpkg-deb -c '$deb' | grep -q usr/libexec/kiri/cli-plugins/docker-buildx && ! dpkg-deb -c '$deb' | grep -q usr/lib/docker/"
  else
    check "deb carries no docker CLI" "! dpkg-deb -c '$deb' | grep -q libexec/kiri"
  fi
  check "deb carries no GUI window or launcher" "! dpkg-deb -c '$deb' | grep -E -q 'usr/lib/kiri/kiri-window$|kiri\.desktop$'"
  check "deb has no libc6, GTK, WebKitGTK, or polkit dependencies" "! dpkg-deb -f '$deb' Depends | grep -E -q 'libc6|gtk|webkit2gtk|pkexec|policykit' && ! dpkg-deb -f '$deb' Recommends | grep -E -q 'gtk|webkit2gtk|pkexec|policykit' && dpkg-deb -f '$deb' Recommends | grep -q 'apparmor' && dpkg-deb -f '$deb' Suggests | grep -q 'kiri-ui'"
  check "deb maintainer scripts" "rm -rf '$tmp/deb-ctl' && dpkg-deb -e '$deb' '$tmp/deb-ctl' && test -x '$tmp/deb-ctl/postinst' -a -x '$tmp/deb-ctl/prerm' -a -x '$tmp/deb-ctl/postrm'"
  rpm -qpi "$rpm" 2>/dev/null | grep -E '^(Name|Version|Release|Architecture|License|Size|Summary)' | sed 's/^/     /'
  check "rpm lists kiri, kiri-init, kiri-forge, kfg, unit, licences" "rpm -qpl '$rpm' | grep -q '^/usr/bin/kiri$' && rpm -qpl '$rpm' | grep -q /usr/bin/kiri-init && rpm -qpl '$rpm' | grep -q /usr/bin/kiri-forge && rpm -qpl '$rpm' | grep -q /usr/bin/kfg && rpm -qpl '$rpm' | grep -q /usr/lib/systemd/system/kiri.service && rpm -qpl '$rpm' | grep -q LICENSE && rpm -qpl '$rpm' | grep -q NOTICE"
  check "rpm carries no GUI window or launcher" "! rpm -qpl '$rpm' | grep -E -q 'kiri-window$|kiri\.desktop$'"
  check "rpm needs nothing beyond rpmlib, shadow-utils, /bin/sh, update-alternatives" "! rpm -qp --requires '$rpm' | grep -v -E '^(rpmlib|shadow-utils|/bin/sh|/usr/sbin/update-alternatives|rtld)'"
  check "rpm has no GTK, WebKitGTK, or polkit dependencies and provides kiri-engine" "! rpm -qp --requires '$rpm' | grep -E -q 'gtk|webkit2gtk|polkit' && ! rpm -qp --recommends '$rpm' | grep -E -q 'gtk|webkit2gtk|polkit' && rpm -qp --provides '$rpm' | grep -q 'kiri-engine' && rpm -qp --suggests '$rpm' | grep -qx 'kiri-ui'"
  check "rpm scripts: pre, post, preun, postun" "rpm -qp --scripts '$rpm' | grep -q preinstall && rpm -qp --scripts '$rpm' | grep -q postinstall && rpm -qp --scripts '$rpm' | grep -q preuninstall && rpm -qp --scripts '$rpm' | grep -q postuninstall"

  echo "== .deb in a privileged Ubuntu container"
  local c=kiri-deb-test-$name debname; debname=$(basename "$deb")
  local climount=()
  [ -n "$clidir" ] && climount=(-v "$(cd "$clidir" && pwd):/opt/docker:ro")
  $docker rm -f "$c" >/dev/null 2>&1
  $docker run -d --name "$c" --privileged --tmpfs /run --tmpfs /tmp -v "$out:/pkg:ro" "${climount[@]}" ubuntu:24.04 sleep infinity >/dev/null
  step "$c" "dpkg -i" "dpkg -i /pkg/$debname"
  step "$c" "/usr/bin/kiri, kiri-init, unit, copyright" "test -x /usr/bin/kiri -a -x /usr/bin/kiri-init -a -f /lib/systemd/system/kiri.service -a -f /usr/share/doc/$name/copyright"
  step "$c" "group kiri made by postinst" "getent group kiri"
  step "$c" "engine starts as the unit would" "mkdir -p /run/kiri /var/lib/kiri-daemon && chmod 755 /run/kiri && (KIRI_SOCKET=/run/kiri/docker.sock KIRI_SOCKET_GROUP=kiri HOME=/var/lib/kiri-daemon nohup /usr/bin/kiri daemon >/var/log/kiri.log 2>&1 &) && for i in \$(seq 30); do [ -S /run/kiri/docker.sock ] && exit 0; sleep 1; done; cat /var/log/kiri.log; exit 1"
  step "$c" "socket owned by group kiri, mode 660" "stat -c '%G %a' /run/kiri/docker.sock | grep -q '^kiri 660'"
  step "$c" "/var/lib/kiri is 710, not world-readable" "test \"\$(stat -c %a /var/lib/kiri)\" = 710"
  local cli
  if [ "$full" = 1 ]; then
    step "$c" "/usr/bin/docker is Kiri's, through update-alternatives" "readlink -f /usr/bin/docker | grep -q /usr/libexec/kiri/docker"
    step "$c" "docker version, no DOCKER_HOST needed" "for i in \$(seq 30); do docker version >/dev/null 2>&1 && break; sleep 1; done; docker version --format '{{.Server.Os}}' | grep -q linux"
    step "$c" "docker compose and buildx plugins found" "docker compose version | grep -q 'v5' && docker buildx version | grep -q 'v0.38'"
    step "$c" "DOCKER_HOST set by the user wins over Kiri's default" "DOCKER_HOST=unix:///nonexistent docker version 2>&1 | grep -q nonexistent"
    cli=docker
  elif [ -n "$clidir" ]; then
    step "$c" "docker version through the socket" "for i in \$(seq 30); do /opt/docker/docker -H unix:///run/kiri/docker.sock version >/dev/null 2>&1 && break; sleep 1; done; /opt/docker/docker -H unix:///run/kiri/docker.sock version --format '{{.Server.Os}}' | grep -q linux"
    cli="/opt/docker/docker -H unix:///run/kiri/docker.sock"
  fi
  if [ -n "${cli:-}" ]; then
    # Nested in a container, overlay on overlay: the engine may answer the API
    # yet not run a container. test-host.sh proves that on a real host.
    step "$c" "docker run alpine on the packaged engine (nested; may be denied by the host)" "timeout -s KILL 120 $cli run --rm alpine cat /etc/alpine-release | grep -q '^3\.'"
  else
    echo "  [skip] docker run (pass a static docker CLI dir as the 3rd argument)"
  fi
  step "$c" "dpkg -r removes binaries, keeps data" "dpkg -r $name && test ! -e /usr/bin/kiri -a ! -e /lib/systemd/system/kiri.service && test -d /var/lib/kiri-daemon"
  [ "$full" = 1 ] && step "$c" "docker alternative withdrawn" "test ! -e /usr/bin/docker"
  step "$c" "dpkg -P drops data and group" "dpkg -P $name && test ! -e /var/lib/kiri -a ! -e /var/lib/kiri-daemon && ! getent group kiri"
  $docker rm -f "$c" >/dev/null 2>&1

  if [ "$full" = 1 ]; then
    # Default apt install on Ubuntu 22.04 must stay headless without GUI packages
    # (#532), and kiri ui must guide users to install kiri-ui.
    echo "== .deb installs headless on Ubuntu 22.04 (without GUI deps)"
    local c22=kiri-deb22-test-$name debname22
    debname22=$(basename "$deb")
    $docker rm -f "$c22" >/dev/null 2>&1
    $docker run -d --name "$c22" --privileged --tmpfs /run --tmpfs /tmp -v "$out:/pkg:ro" ubuntu:22.04 sleep infinity >/dev/null
    step "$c22" "apt installs kiri cleanly without GUI packages" "apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y /pkg/$debname22 && ! dpkg -s libgtk-3-0 >/dev/null 2>&1 && ! dpkg -s libwebkit2gtk-4.1-0 >/dev/null 2>&1"
    step "$c22" "kiri ui explains how to install kiri-ui" "! /usr/bin/kiri ui >/dev/null 2>&1 && /usr/bin/kiri ui 2>&1 | grep -q 'kiri-ui'"
    step "$c22" "dpkg -r removes the package" "dpkg -r $name && test ! -e /usr/bin/kiri"
    $docker rm -f "$c22" >/dev/null 2>&1
  fi

  echo "== .rpm in a Fedora container"
  local rpmname; rpmname=$(basename "$rpm")
  $docker run --rm -v "$out:/pkg:ro" fedora:41 bash -c "
    rpm -ivh /pkg/$rpmname >/tmp/i.log 2>&1 || { cat /tmp/i.log; exit 1; }
    test -x /usr/bin/kiri && test -x /usr/bin/kiri-init && test -f /usr/lib/systemd/system/kiri.service && test -f /usr/share/licenses/$name/LICENSE || exit 2
    getent group kiri >/dev/null || exit 3
    rpm -q $name >/dev/null || exit 4
    rpm -V $name || exit 7
    if [ $full = 1 ]; then readlink -f /usr/bin/docker | grep -q /usr/libexec/kiri/docker || exit 8; docker --version | grep -q 'version 29' || exit 9; fi
    rpm -e $name >/tmp/e.log 2>&1 || { cat /tmp/e.log; exit 5; }
    test ! -e /usr/bin/kiri && test ! -e /usr/lib/systemd/system/kiri.service && test ! -e /usr/bin/docker || exit 6
    echo RPM-OK" >"$tmp/rpm-test.log" 2>&1
  local code=$?
  check "rpm -ivh lays files, group, verifies$([ "$full" = 1 ] && echo ', docker on PATH'), rpm -e removes cleanly (exit $code)" "test $code -eq 0 && grep -q RPM-OK '$tmp/rpm-test.log'"
  [ $code -ne 0 ] && sed 's/^/         /' "$tmp/rpm-test.log" | tail -5
}

test_ui_package() {
  local deb rpm base_deb base_rpm
  deb=$(ls "$out"/kiri-ui_*.deb) rpm=$(ls "$out"/kiri-ui-[0-9]*.rpm)
  base_deb=$(ls "$out"/kiri_*.deb) base_rpm=$(ls "$out"/kiri-[0-9]*.rpm)
  echo
  echo "#### kiri-ui"
  echo "== packages"
  dpkg-deb -I "$deb" | sed -n '2,9p' | sed 's/^/     /'
  check "deb lists kiri-window, desktop, icons, metainfo, copyright" "dpkg-deb -c '$deb' | grep -q 'usr/lib/kiri/kiri-window$' && dpkg-deb -c '$deb' | grep -q 'usr/share/applications/kiri.desktop$' && dpkg-deb -c '$deb' | grep -q 'usr/share/icons/hicolor/scalable/apps/kiri.svg$' && dpkg-deb -c '$deb' | grep -q 'usr/share/metainfo/dev.kiri.Kiri.metainfo.xml$' && dpkg-deb -c '$deb' | grep -q 'usr/share/doc/kiri-ui/copyright$'"
  check "deb declares kiri/kiri-lite, libc6, GTK 3, WebKitGTK 4.1, and Breaks/Replaces" "dpkg-deb -f '$deb' Depends | grep -q 'kiri (=' && dpkg-deb -f '$deb' Depends | grep -q 'kiri-lite (=' && dpkg-deb -f '$deb' Depends | grep -q 'libc6 (>=' && dpkg-deb -f '$deb' Depends | grep -q 'libgtk-3-0' && dpkg-deb -f '$deb' Depends | grep -q 'libwebkit2gtk-4.1-0' && dpkg-deb -f '$deb' Recommends | grep -q 'pkexec' && dpkg-deb -f '$deb' Breaks | grep -q 'kiri (<<' && dpkg-deb -f '$deb' Replaces | grep -q 'kiri (<<'"
  check "deb prerm script" "rm -rf '$tmp/deb-ui-ctl' && dpkg-deb -e '$deb' '$tmp/deb-ui-ctl' && test -x '$tmp/deb-ui-ctl/prerm'"
  rpm -qpi "$rpm" 2>/dev/null | grep -E '^(Name|Version|Release|Architecture|License|Size|Summary)' | sed 's/^/     /'
  check "rpm lists kiri-window, desktop, icons, metainfo, licences" "rpm -qpl '$rpm' | grep -q '^/usr/lib/kiri/kiri-window$' && rpm -qpl '$rpm' | grep -q '/usr/share/applications/kiri.desktop$' && rpm -qpl '$rpm' | grep -q '/usr/share/icons/hicolor/scalable/apps/kiri.svg$' && rpm -qpl '$rpm' | grep -q '/usr/share/metainfo/dev.kiri.Kiri.metainfo.xml$' && rpm -qpl '$rpm' | grep -q LICENSE && rpm -qpl '$rpm' | grep -q NOTICE"
  check "rpm requires kiri-engine, gtk3, webkit2gtk4.1 and conflicts older kiri" "rpm -qp --requires '$rpm' | grep -q 'kiri-engine =' && rpm -qp --requires '$rpm' | grep -qx 'gtk3' && rpm -qp --requires '$rpm' | grep -qx 'webkit2gtk4.1' && rpm -qp --recommends '$rpm' | grep -qx 'polkit' && rpm -qp --conflicts '$rpm' | grep -q 'kiri <'"
  check "rpm preun script" "rpm -qp --scripts '$rpm' | grep -q preuninstall"

  echo "== kiri-ui .deb glibc floor and missing-libs check on Ubuntu 22.04"
  local cui=kiri-deb22-test-ui uidebname basedebname
  uidebname=$(basename "$deb")
  basedebname=$(basename "$base_deb")
  $docker rm -f "$cui" >/dev/null 2>&1
  $docker run -d --name "$cui" --privileged --tmpfs /run --tmpfs /tmp -v "$out:/pkg:ro" ubuntu:22.04 sleep infinity >/dev/null
  step "$cui" "dpkg installs kiri then kiri-ui (--force-depends without GTK)" "dpkg -i /pkg/$basedebname && dpkg --force-depends -i /pkg/$uidebname"
  step "$cui" "window binary meets glibc 2.35 floor" "ldd /usr/lib/kiri/kiri-window >/dev/null 2>&1 && ! ldd /usr/lib/kiri/kiri-window 2>&1 | grep -q 'GLIBC_'"
  step "$cui" "kiri ui explains missing GTK and WebKitGTK libraries" "! /usr/bin/kiri ui >/dev/null 2>&1 && /usr/bin/kiri ui 2>&1 | grep -q 'WebKitGTK 4.1 (missing:'"
  step "$cui" "dpkg -r kiri-ui removes window while keeping kiri" "dpkg -r kiri-ui && test ! -e /usr/lib/kiri/kiri-window -a -x /usr/bin/kiri && dpkg -r kiri"
  $docker rm -f "$cui" >/dev/null 2>&1

  echo "== kiri-ui .rpm in a Fedora container"
  local uirpmname baserpmname
  uirpmname=$(basename "$rpm")
  baserpmname=$(basename "$base_rpm")
  $docker run --rm -v "$out:/pkg:ro" fedora:41 bash -c "
    rpm -ivh /pkg/$baserpmname >/tmp/ib.log 2>&1 || { cat /tmp/ib.log; exit 1; }
    rpm -ivh --nodeps /pkg/$uirpmname >/tmp/iu.log 2>&1 || { cat /tmp/iu.log; exit 2; }
    test -x /usr/lib/kiri/kiri-window && test -f /usr/share/applications/kiri.desktop && test -f /usr/share/licenses/kiri-ui/LICENSE || exit 3
    rpm -V kiri-ui || exit 4
    rpm -e kiri-ui >/tmp/eu.log 2>&1 || { cat /tmp/eu.log; exit 5; }
    test ! -e /usr/lib/kiri/kiri-window && test -x /usr/bin/kiri || exit 6
    rpm -e kiri >/tmp/eb.log 2>&1 || { cat /tmp/eb.log; exit 7; }
    echo RPM-UI-OK" >"$tmp/rpm-ui-test.log" 2>&1
  local code=$?
  check "rpm -ivh kiri-ui lays window and launcher, verifies, rpm -e keeps kiri (exit $code)" "test $code -eq 0 && grep -q RPM-UI-OK '$tmp/rpm-ui-test.log'"
  [ $code -ne 0 ] && sed 's/^/         /' "$tmp/rpm-ui-test.log" | tail -5
}

test_package kiri-lite 0
ls "$out"/kiri_*.deb >/dev/null 2>&1 && test_package kiri 1
ls "$out"/kiri-ui_*.deb >/dev/null 2>&1 && test_ui_package
echo
echo "== $fail failed"
exit $fail

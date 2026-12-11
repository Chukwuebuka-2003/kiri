#!/bin/bash
# Kiri's Linux packages from the static (musl) binaries:
#   packaging/linux/build.sh <bindir> <outdir> [arch] [cli-dir] [window]
#     bindir   holds kiri and kiri-init (cargo xtask linux: target/linux/release,
#              or scripts/windows-engine.sh: target/linux-x86_64-musl), and
#              kiri-forge from fetch-forge.sh (else /usr/bin/kiri-forge links to kiri)
#     outdir   gets the packages
#     arch     x86_64 (default) or aarch64
#     cli-dir  docker, docker-compose, docker-buildx from fetch-cli.sh; with it
#              the headless `kiri` package is built too, else only `kiri-lite`
#     window   kiri built with --features window for this arch (glibc, GTK 3,
#              WebKitGTK 4.1); with it `kiri-ui` is built too (/usr/lib/kiri/kiri-window,
#              launcher, icons, GTK/WebKitGTK deps). Without it, `kiri ui` guides
#              users to install `kiri-ui` or use the terminal.
# Packages:
#   kiri-lite  the engine: kiri, kiri-init, the systemd unit        (~2 MB)
#   kiri       headless engine plus the docker CLI, Compose, buildx (~60 MB)
#   kiri-ui    optional desktop window for kiri / kiri-lite         (when window given)
# Needs dpkg-deb (any Debian/Ubuntu, also in WSL) and rpmbuild (apt install rpm).
# Either tool missing: those packages are skipped with a note.
set -euo pipefail
# Directories in the packages are made here with mkdir -p and keep this
# mask; a builder's stricter umask would otherwise ship 0750 /usr/bin.
umask 022
bindir=$(cd "$1" && pwd) outdir=$2 arch=${3:-x86_64} clidir=${4:-} window=${5:-}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# tr: a Windows checkout has CRLF line endings.
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1 | tr -d '\r')
# A test build's 0.1.8-dev.42 is 0.1.8~dev.42 here: rpm takes no "-" in a
# version, and "~" sorts before the release in both dpkg and rpm.
version=${version/-/\~}
case $arch in
  x86_64) deb_arch=amd64 ;;
  aarch64) deb_arch=arm64 ;;
  *) echo "arch must be x86_64 or aarch64" >&2; exit 1 ;;
esac
for b in kiri kiri-init; do
  [ -x "$bindir/$b" ] || { echo "no $bindir/$b" >&2; exit 1; }
done
if [ -n "$clidir" ]; then
  clidir=$(cd "$clidir" && pwd)
  for b in docker docker-compose docker-buildx; do
    [ -x "$clidir/$b" ] || { echo "no $clidir/$b (run fetch-cli.sh)" >&2; exit 1; }
  done
fi
if [ -n "$window" ]; then
  [ -x "$window" ] || { echo "no $window" >&2; exit 1; }
  window=$(cd "$(dirname "$window")" && pwd)/$(basename "$window")
fi
# The strongest glibc the window binary really needs: the highest non-weak
# GLIBC_ version it references. Weak refs (pidfd_spawnp, pidfd_getpid at
# 2.39) only warn on older systems, so they must not raise the floor.
# Reading the build host's glibc instead did exactly that and broke Ubuntu
# 22.04 (#252). Empty when objdump is missing or finds nothing; the caller
# then falls back to the host's version.
glibc_floor() { # binary -> e.g. 2.34
  local v
  v=$(command -v objdump >/dev/null 2>&1 && objdump -T "$1" 2>/dev/null | grep -v ' w ' | grep -o 'GLIBC_2\.[0-9]*' | sed 's/GLIBC_//' | sort -Vu | tail -1)
  [ -n "$v" ] && printf '%s' "$v"
}
mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The files both packages share, into a staging root.
stage_engine() { # root unitdir
  mkdir -p "$1/usr/bin" "$1/$2"
  install -m 755 "$bindir/kiri" "$bindir/kiri-init" "$1/usr/bin/"
  if [ -x "$bindir/kiri-forge" ]; then
    install -m 755 "$bindir/kiri-forge" "$1/usr/bin/"
  else
    # A local build without fetch-forge.sh: kiri answers as kiri-forge itself.
    # The release build always fetches the pinned one (scripts/ci/linux-build.sh).
    echo "no $bindir/kiri-forge (run fetch-forge.sh): linking kiri-forge to kiri" >&2
    ln -sf kiri "$1/usr/bin/kiri-forge"
  fi
  ln -sf kiri-forge "$1/usr/bin/kfg"
  install -m 644 "$here/kiri.service" "$1/$2/kiri.service"
  # The password prompt for `kiri host-access` (the window's setup checklist).
  install -D -m 644 "$here/dev.kiri.host-access.policy" "$1/usr/share/polkit-1/actions/dev.kiri.host-access.policy"
  # NetworkManager leaves Kiri's bridges and veths alone.
  install -D -m 644 "$here/kiri-nm.conf" "$1/usr/lib/NetworkManager/conf.d/kiri.conf"
}
stage_cli() { # root
  # The plugins stay in Kiri's own directory: /usr/lib/docker/cli-plugins
  # belongs to Docker's packages (docker-compose-plugin, docker-desktop), and
  # dpkg/rpm refuse to install over their files. postinst links them there
  # through update-alternatives when the slot is free, as with /usr/bin/docker.
  mkdir -p "$1/usr/libexec/kiri/bin" "$1/usr/libexec/kiri/cli-plugins"
  install -m 755 "$clidir/docker" "$1/usr/libexec/kiri/bin/docker"
  install -m 755 "$here/docker-wrapper" "$1/usr/libexec/kiri/docker"
  install -m 755 "$clidir/docker-compose" "$1/usr/libexec/kiri/cli-plugins/docker-compose"
  install -m 755 "$clidir/docker-buildx" "$1/usr/libexec/kiri/cli-plugins/docker-buildx"
}
# The AppStream entry software centers list Kiri by, with this version.
metainfo() { # destination
  mkdir -p "$(dirname "$1")"
  sed -e "s/@VERSION@/$version/" -e "s/@DATE@/$(date -u +%Y-%m-%d)/" "$root/contrib/linux/dev.kiri.Kiri.metainfo.xml" > "$1"
  chmod 644 "$1"
}
# The window, its launcher, the app icon and the AppStream entry.
stage_window() { # root
  mkdir -p "$1/usr/lib/kiri" "$1/usr/share/applications"
  install -m 755 "$window" "$1/usr/lib/kiri/kiri-window"
  install -m 644 "$root/contrib/linux/kiri.desktop" "$1/usr/share/applications/kiri.desktop"
  metainfo "$1/usr/share/metainfo/dev.kiri.Kiri.metainfo.xml"
  for s in 16 32 64 128 256 512; do
    install -D -m 644 "$root/brand/icon/png/kiri-app-icon-$s.png" "$1/usr/share/icons/hicolor/${s}x${s}/apps/kiri.png"
  done
  install -D -m 644 "$root/brand/icon/kiri-app-icon.svg" "$1/usr/share/icons/hicolor/scalable/apps/kiri.svg"
}

# ---- .deb (plain dpkg-deb: no debhelper, no build dependencies) ----
build_deb() { # name full(0|1)
  local name=$1 full=$2 pkg=$work/deb-$1 other
  rm -rf "$pkg"
  stage_engine "$pkg" lib/systemd/system
  [ "$full" = 1 ] && stage_cli "$pkg"
  mkdir -p "$pkg/DEBIAN" "$pkg/usr/share/doc/$name"
  install -m 644 "$root/LICENSE" "$root/NOTICE" "$pkg/usr/share/doc/$name/"
  cat > "$pkg/usr/share/doc/$name/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: kiri
Source: https://github.com/libracoder/kiri

Files: *
Copyright: 2026 Kiri
License: Apache-2.0
 See LICENSE and NOTICE in this directory.
EOF
  if [ "$full" = 1 ]; then
    cat >> "$pkg/usr/share/doc/$name/copyright" <<EOF

Files: usr/libexec/kiri/bin/docker usr/libexec/kiri/cli-plugins/*
Copyright: Docker, Inc.
License: Apache-2.0
 The docker CLI, Docker Compose and Docker Buildx, unmodified, from
 download.docker.com and github.com/docker.
EOF
  fi
  local size; size=$(du -sk "$pkg/usr" | cut -f1)
  if [ "$full" = 1 ]; then other=kiri-lite; else other=kiri; fi
  cat > "$pkg/DEBIAN/control" <<EOF
Package: $name
Version: $version
Section: admin
Priority: optional
Architecture: $deb_arch
Installed-Size: $size
Maintainer: Kiri <kiri@canestack.com>
Homepage: https://runkiri.com
Conflicts: $other
Replaces: $other
$([ "$full" = 1 ] && echo "Suggests: kiri-ui" || echo "Suggests: docker-cli | docker.io, kiri-ui")
Recommends: apparmor
Description: Tiny, fast container runtime (Docker API)$([ "$full" = 1 ] || echo ", engine only")
 Kiri runs containers on this machine's kernel and speaks the Docker API on
 /run/kiri/docker.sock for users in the kiri group. No VM, no daemon other
 than kiri itself. Members of the kiri group can run containers as root on
 this machine; treat it like the docker group.
$(if [ "$full" = 1 ]; then echo " .
 This package is headless by default and brings the docker CLI, Compose and
 buildx with it, as Kiri.app does on the Mac: \`docker run\` works right after
 installing. A docker CLI from another package keeps precedence on PATH. For
 the desktop window (x86-64), install kiri-ui."; else echo " .
 Engine only: point any docker CLI at it with
  docker context create kiri --docker host=unix:///run/kiri/docker.sock"; fi)
EOF
  sed -i '/^$/d' "$pkg/DEBIAN/control"
  for s in postinst prerm postrm; do install -m 755 "$here/deb/$s" "$pkg/DEBIAN/$s"; done
  # Re-check the plugin links when another package changes Docker's plugin folders.
  [ "$full" = 1 ] && printf 'interest-noawait /usr/lib/docker/cli-plugins\ninterest-noawait /usr/libexec/docker/cli-plugins\ninterest-noawait /usr/local/lib/docker/cli-plugins\ninterest-noawait /usr/local/libexec/docker/cli-plugins\n' > "$pkg/DEBIAN/triggers"
  local deb=$outdir/${name}_${version}_${deb_arch}.deb
  dpkg-deb --build --root-owner-group "$pkg" "$deb" >/dev/null
  echo "$deb"
}

build_deb_ui() {
  local name=kiri-ui pkg=$work/deb-kiri-ui
  rm -rf "$pkg"
  stage_window "$pkg"
  mkdir -p "$pkg/DEBIAN" "$pkg/usr/share/doc/$name"
  install -m 644 "$root/LICENSE" "$root/NOTICE" "$pkg/usr/share/doc/$name/"
  cat > "$pkg/usr/share/doc/$name/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: kiri
Source: https://github.com/libracoder/kiri

Files: *
Copyright: 2026 Kiri
License: Apache-2.0
 See LICENSE and NOTICE in this directory.
EOF
  local size floor
  size=$(du -sk "$pkg/usr" | cut -f1)
  floor=$(glibc_floor "$window" || ldd --version | sed -n '1s/.* //p')
  cat > "$pkg/DEBIAN/control" <<EOF
Package: $name
Version: $version
Section: admin
Priority: optional
Architecture: $deb_arch
Installed-Size: $size
Maintainer: Kiri <kiri@canestack.com>
Homepage: https://runkiri.com
Depends: kiri (= $version) | kiri-lite (= $version), libc6 (>= $floor), libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0
Recommends: pkexec | policykit-1
Breaks: kiri (<< $version)
Replaces: kiri (<< $version)
Description: Desktop window for Kiri (Docker API container runtime)
 Provides /usr/lib/kiri/kiri-window, the desktop launcher, icons, and
 system tray integration for Kiri (\`kiri ui\`).
EOF
  install -m 755 "$here/deb/kiri-ui.prerm" "$pkg/DEBIAN/prerm"
  local deb=$outdir/${name}_${version}_${deb_arch}.deb
  dpkg-deb --build --root-owner-group "$pkg" "$deb" >/dev/null
  echo "$deb"
}

# ---- .rpm ----
build_rpm() { # name full(0|1)
  local top=$work/rpm-$1
  mkdir -p "$top"/{SOURCES,BUILD,RPMS,SRPMS,SPECS}
  cp "$bindir/kiri" "$bindir/kiri-init" "$here/kiri.service" "$here/dev.kiri.host-access.policy" "$here/kiri-nm.conf" "$root/LICENSE" "$root/NOTICE" "$top/SOURCES/"
  local with=()
  if [ -x "$bindir/kiri-forge" ]; then
    cp "$bindir/kiri-forge" "$top/SOURCES/kiri-forge"
    with+=(--define "with_forge 1")
  fi
  if [ "$2" = 1 ]; then
    cp "$clidir/docker" "$top/SOURCES/docker"
    cp "$clidir/docker-compose" "$clidir/docker-buildx" "$here/docker-wrapper" "$top/SOURCES/"
    with+=(--define "with_cli 1")
  fi
  # xz at level 6, as dpkg-deb packs the .deb: rpmbuild's default (zstd at
  # level 19 on new distros, gzip on old) left the rpm about a quarter bigger.
  # Every rpm distro Kiri supports reads xz.
  rpmbuild -bb --quiet --define "_topdir $top" --define "kiri_name $1" --define "kiri_version $version" --define "kiri_arch $arch" \
    --define "_binary_payload w6.xzdio" \
    --define "_unitdir /usr/lib/systemd/system" --define "_licensedir /usr/share/licenses" "${with[@]}" \
    --target "$arch" "$here/rpm/kiri.spec"
  local rpm; rpm=$(ls "$top"/RPMS/*/"$1"-*.rpm)
  cp "$rpm" "$outdir/"
  echo "$outdir/$(basename "$rpm")"
}

build_rpm_ui() {
  local top=$work/rpm-kiri-ui
  mkdir -p "$top"/{SOURCES,BUILD,RPMS,SRPMS,SPECS}
  cp "$window" "$top/SOURCES/kiri-window"
  cp "$root/contrib/linux/kiri.desktop" "$root/brand/icon/kiri-app-icon.svg" "$root/LICENSE" "$root/NOTICE" "$top/SOURCES/"
  metainfo "$top/SOURCES/dev.kiri.Kiri.metainfo.xml"
  for s in 16 32 64 128 256 512; do cp "$root/brand/icon/png/kiri-app-icon-$s.png" "$top/SOURCES/"; done
  rpmbuild -bb --quiet --define "_topdir $top" --define "kiri_version $version" --define "kiri_arch $arch" \
    --define "_binary_payload w6.xzdio" \
    --define "_licensedir /usr/share/licenses" \
    --target "$arch" "$here/rpm/kiri-ui.spec"
  local rpm; rpm=$(ls "$top"/RPMS/*/kiri-ui-*.rpm)
  cp "$rpm" "$outdir/"
  echo "$outdir/$(basename "$rpm")"
}

if command -v dpkg-deb >/dev/null; then
  build_deb kiri-lite 0
  [ -n "$clidir" ] && build_deb kiri 1
  [ -n "$window" ] && build_deb_ui
else
  echo "dpkg-deb not found: no .deb" >&2
fi
if command -v rpmbuild >/dev/null; then
  build_rpm kiri-lite 0
  [ -n "$clidir" ] && build_rpm kiri 1
  [ -n "$window" ] && build_rpm_ui
else
  echo "rpmbuild not found: no .rpm (apt install rpm)" >&2
fi
[ -n "$clidir" ] || echo "(no cli-dir given: only kiri-lite; run fetch-cli.sh and pass its directory for the full kiri package)" >&2

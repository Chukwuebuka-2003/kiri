#!/usr/bin/env bash
# Runs the official Kubernetes CRI validation suite (critest v1.37.0) against
# Kiri running in Linux node mode on unix:///run/kiri/cri.sock.
#
# Expected skips (4 specs in SeccompProfilePath):
# - 2 unconfined/nil specs expect `Seccomp: 0`, whereas Kiri intentionally keeps
#   its host-boundary seccomp filter (`Seccomp: 2`) on every container.
# - 2 localhost profile specs place profiles in /tmp outside Kiri's trusted
#   seccomp_root (/var/lib/kubelet/seccomp).
set -euo pipefail

CRITEST_VERSION="${CRITEST_VERSION:-v1.37.0}"
CNI_VERSION="${CNI_VERSION:-v1.6.2}"
ENDPOINT="${KIRI_CRI_ENDPOINT:-unix:///run/kiri/cri.sock}"

arch=$(uname -m)
case "$arch" in
  x86_64) go_arch=amd64 ;;
  aarch64|arm64) go_arch=arm64 ;;
  *) echo "unsupported arch: $arch" >&2; exit 1 ;;
esac

if [ ! -x /opt/cni/bin/bridge ] || [ ! -x /opt/cni/bin/portmap ] || [ ! -x /opt/cni/bin/loopback ]; then
  mkdir -p /opt/cni/bin
  tmp_cni=$(mktemp)
  curl -fsSL "https://github.com/containernetworking/plugins/releases/download/${CNI_VERSION}/cni-plugins-linux-${go_arch}-${CNI_VERSION}.tgz" -o "$tmp_cni"
  tar --no-same-owner -xzf "$tmp_cni" -C /opt/cni/bin
  rm -f "$tmp_cni"
fi
# Kiri rejects CNI binaries under group/world-writable ancestors (e.g. /opt 0777 on CI images).
chmod go-w /opt /opt/cni /opt/cni/bin
chmod -R go-w /opt/cni/bin

if [ ! -f /etc/cni/net.d/10-kiri-bridge.conflist ] && {
  [ ! -d /etc/cni/net.d ] || [ -z "$(ls -A /etc/cni/net.d 2>/dev/null)" ] || [ -f /etc/cni/net.d/87-podman-bridge.conflist ]
}; then
  mkdir -p /etc/cni/net.d
  chmod go-w /etc/cni /etc/cni/net.d
  cat > /etc/cni/net.d/10-kiri-bridge.conflist <<'EOF'
{
  "cniVersion": "1.0.0",
  "name": "kiri-ci-bridge",
  "plugins": [
    {
      "type": "bridge",
      "bridge": "cni0",
      "isGateway": true,
      "ipMasq": true,
      "hairpinMode": true,
      "ipam": {
        "type": "host-local",
        "ranges": [[{"subnet": "10.88.0.0/16"}]],
        "routes": [{"dst": "0.0.0.0/0"}]
      }
    },
    {"type": "portmap", "capabilities": {"portMappings": true}},
    {"type": "loopback"}
  ]
}
EOF
fi

if [ ! -x /usr/local/bin/critest ]; then
  tmp_ct=$(mktemp -d)
  curl -fsSL "https://github.com/kubernetes-sigs/cri-tools/releases/download/${CRITEST_VERSION}/critest-${CRITEST_VERSION}-linux-${go_arch}.tar.gz" -o "$tmp_ct/critest.tgz"
  tar -xzf "$tmp_ct/critest.tgz" -C "$tmp_ct"
  install -m 755 "$tmp_ct/critest" /usr/local/bin/critest
  rm -rf "$tmp_ct"
fi

if ! systemctl is-active --quiet kiri || [ ! -f /etc/systemd/system/kiri.service.d/node.conf ]; then
  kiri node enable --yes
fi

for _ in $(seq 1 60); do
  [ -S /run/kiri/cri.sock ] && break
  sleep 0.5
done
[ -S /run/kiri/cri.sock ] || { echo "CRI socket /run/kiri/cri.sock did not appear" >&2; exit 1; }

/usr/local/bin/critest --version
exec /usr/local/bin/critest \
  --runtime-endpoint="$ENDPOINT" \
  --ginkgo.skip="should support seccomp unconfined on the container|should support nil profile, which is unconfined|should support seccomp localhost profile on the container|runtime should support an seccomp profile that blocks setting hostname with SYS_ADMIN"

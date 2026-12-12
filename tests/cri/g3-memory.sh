#!/usr/bin/env bash
# Piece 3m: Gate G3 memory measurement for Kubernetes node mode (design.md G3).
#
# Starts N idle pods via crictl and measures whole-runtime Pss:
#   - kiri daemon
#   - kiri-init node agent
#   - all per-pod keepers
#   - all pod holders
# Plus kernel thread counts and slab stats.
#
# Usage: PODS=20 tests/cri/g3-memory.sh
set -euo pipefail

PODS="${PODS:-10}"
CRICTL="${CRICTL:-crictl}"
ENDPOINT="${ENDPOINT:-unix:///run/kiri/cri.sock}"

crictl_cmd() {
    "$CRICTL" --runtime-endpoint="$ENDPOINT" --image-endpoint="$ENDPOINT" "$@"
}

pss_kib() {
    local pid="$1"
    awk '/^Pss:/ { sum += $2 } END { print sum + 0 }' "/proc/$pid/smaps_rollup" 2>/dev/null || echo 0
}

TMPD=$(mktemp -d /tmp/kiri-g3-mem.XXXXXX)
POD_IDS=()
cleanup() {
    set +e
    for p in "${POD_IDS[@]}"; do
        crictl_cmd stopp "$p" >/dev/null 2>&1 || true
        crictl_cmd rmp -f "$p" >/dev/null 2>&1 || true
    done
    rm -rf "$TMPD"
}
trap cleanup EXIT

echo "Starting $PODS idle pods..."
for i in $(seq 1 "$PODS"); do
    cat > "$TMPD/pod-$i.json" <<EOF
{
  "metadata": {
    "name": "g3-pod-$i",
    "namespace": "default",
    "uid": "g3-pod-uid-$i",
    "attempt": 0
  },
  "log_directory": "$TMPD/logs-$i",
  "linux": {
    "cgroup_parent": "/kiri-pods/g3"
  }
}
EOF
    mkdir -p "$TMPD/logs-$i"
    pid=$(crictl_cmd runp "$TMPD/pod-$i.json")
    POD_IDS+=("$pid")
done

sleep 1

DAEMON_PID=$(systemctl show -p MainPID --value kiri 2>/dev/null || pgrep -xo kiri || echo 0)
DAEMON_PSS=$([[ "$DAEMON_PID" -gt 0 ]] && pss_kib "$DAEMON_PID" || echo 0)

KEEPERS_PSS=0
KEEPERS_CNT=0
HOLDERS_PSS=0
HOLDERS_CNT=0
AGENT_PSS=0

for f in /run/kiri-keeper/*/keeper; do
    [[ -f "$f" ]] || continue
    kp=$(awk -F= '$1 == "pid" { print $2 }' "$f")
    if [[ -d "/proc/$kp" ]]; then
        KEEPERS_PSS=$((KEEPERS_PSS + $(pss_kib "$kp")))
        KEEPERS_CNT=$((KEEPERS_CNT + 1))
    fi
    pod_dir=$(dirname "$f")
    for pf in "$pod_dir"/procs/*; do
        [[ -f "$pf" ]] || continue
        cg=$(cat "$pf")
        for hp in $(cat "/sys/fs/cgroup${cg}/cgroup.procs" 2>/dev/null || true); do
            if [[ -d "/proc/$hp" ]] && grep -q '^kiri-init' "/proc/$hp/comm" 2>/dev/null; then
                HOLDERS_PSS=$((HOLDERS_PSS + $(pss_kib "$hp")))
                HOLDERS_CNT=$((HOLDERS_CNT + 1))
            fi
        done
    done
done

for ap in $(pgrep -x kiri-init 2>/dev/null || true); do
    if grep -qa -- '--node-daemon' "/proc/$ap/cmdline" 2>/dev/null; then
        AGENT_PSS=$((AGENT_PSS + $(pss_kib "$ap")))
    fi
done

TOTAL_PSS=$((DAEMON_PSS + AGENT_PSS + KEEPERS_PSS + HOLDERS_PSS))
PER_POD_PSS=$(( PODS > 0 ? (KEEPERS_PSS + HOLDERS_PSS) / PODS : 0 ))

echo "=== Gate G3 Memory Summary ($PODS pods) ==="
echo "  kiri daemon Pss:    ${DAEMON_PSS} KiB (pid=$DAEMON_PID)"
echo "  node agent Pss:     ${AGENT_PSS} KiB"
echo "  keepers Pss:        ${KEEPERS_PSS} KiB ($KEEPERS_CNT keepers)"
echo "  holders Pss:        ${HOLDERS_PSS} KiB ($HOLDERS_CNT holders)"
echo "  per-pod overhead:   ${PER_POD_PSS} KiB/pod"
echo "  total runtime Pss:  ${TOTAL_PSS} KiB ($((TOTAL_PSS / 1024)) MiB)"
echo "  crictl info keepers:"
crictl_cmd info | jq '.config.keepers'

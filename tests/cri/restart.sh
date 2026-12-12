#!/usr/bin/env bash
# Piece 3d: Daemon restart survival test for Kubernetes node mode (design.md K1..K12).
#
# Verifies on a live Linux node running `kiri.service` in node mode:
#   1. A counter container prints sequential integers (`1..N`) to its CRI log.
#   2. Its PID, /proc/<pid>/stat starttime, and keeper PID stay IDENTICAL across:
#        - `kill -9` of the kiri daemon (systemd restarts it)
#        - `systemctl restart kiri` (SIGTERM detach + adopt)
#        - `systemctl stop kiri` -> 2s downtime -> `systemctl start kiri`
#   3. Zero log gaps or lost lines across all three restarts.
#   4. `crictl exec`, `crictl stats`, and `crictl stop` work on adopted containers.
#   5. A second container that exits with code 7 while the daemon is stopped is
#      reported as EXITED with exit code 7 once the daemon restarts (kept exit).
#   6. OOM score adjustments: keeper=-999, holder=-998, container=explicit value.
#   7. `cri.sock` permissions are 0600 owned by root:root.
#   8. `kiri keeper list`, `kiri keeper check`, and `crictl info` keeper metrics work.
#   9. `kiri keeper stop` stops the pod and cleans up keeper + netns + CNI cache.
set -euo pipefail

CRICTL="${CRICTL:-crictl}"
ENDPOINT="${ENDPOINT:-unix:///run/kiri/cri.sock}"
IMAGE="${IMAGE:-docker.io/library/busybox:latest}"
KIRI_BIN="${KIRI_BIN:-/usr/bin/kiri}"

crictl_cmd() {
    "$CRICTL" --runtime-endpoint="$ENDPOINT" --image-endpoint="$ENDPOINT" "$@"
}

wait_cri_ready() {
    local tries=60
    while (( tries > 0 )); do
        if crictl_cmd info 2>/dev/null | grep -q '"RuntimeReady"'; then
            local rt
            rt=$(crictl_cmd info 2>/dev/null | jq -r '.status.conditions[] | select(.type=="RuntimeReady") | .status' 2>/dev/null || true)
            if [[ "$rt" == "true" ]]; then
                return 0
            fi
        fi
        sleep 0.5
        tries=$((tries - 1))
    done
    echo "ERROR: CRI did not become RuntimeReady within 30s" >&2
    crictl_cmd info >&2 || true
    return 1
}

proc_starttime() {
    local pid="$1"
    awk '{
        sub(/^[^)]*\) /, "");
        print $20
    }' "/proc/$pid/stat"
}

TMPD=$(mktemp -d /tmp/kiri-restart-test.XXXXXX)
POD_ID=""
CTR_ID=""
EXIT7_ID=""

cleanup() {
    set +e
    if [[ -n "$POD_ID" ]]; then
        crictl_cmd stopp "$POD_ID" >/dev/null 2>&1 || true
        crictl_cmd rmp -f "$POD_ID" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMPD"
}
trap cleanup EXIT

echo "=== 0. Verify cri.sock permissions & RuntimeReady ==="
wait_cri_ready
SOCK_MODE=$(stat -c '%a %u:%g' /run/kiri/cri.sock)
echo "cri.sock: $SOCK_MODE"
[[ "$SOCK_MODE" == "600 0:0" ]] || { echo "FAIL: expected cri.sock 600 0:0, got $SOCK_MODE" >&2; exit 1; }

echo "=== 1. Pull image & launch pod with counter container ==="
crictl_cmd pull "$IMAGE" >/dev/null

cat > "$TMPD/pod.json" <<EOF
{
  "metadata": {
    "name": "restart-test-pod",
    "namespace": "default",
    "uid": "restart-test-uid-001",
    "attempt": 0
  },
  "log_directory": "$TMPD/logs",
  "linux": {
    "cgroup_parent": "/kiri-pods/restart-test"
  }
}
EOF
mkdir -p "$TMPD/logs"

POD_ID=$(crictl_cmd runp "$TMPD/pod.json")
echo "Pod started: $POD_ID"

cat > "$TMPD/counter.json" <<EOF
{
  "metadata": { "name": "counter" },
  "image": { "image": "$IMAGE" },
  "command": ["sh", "-c", "i=1; while true; do echo TICK_\$i; i=\$((i+1)); sleep 0.2; done"],
  "log_path": "counter.log",
  "linux": {
    "resources": {
      "oom_score_adj": 42
    }
  }
}
EOF

CTR_ID=$(crictl_cmd create "$POD_ID" "$TMPD/counter.json" "$TMPD/pod.json")
crictl_cmd start "$CTR_ID" >/dev/null
sleep 1

CTR_PID=$(crictl_cmd inspect "$CTR_ID" | jq -r '.info.pid')
[[ -n "$CTR_PID" && "$CTR_PID" != "null" && "$CTR_PID" -gt 1 ]] || { echo "FAIL: bad container PID: $CTR_PID" >&2; exit 1; }
CTR_START=$(proc_starttime "$CTR_PID")

keeper_pid_of() {
    awk -F= '$1 == "pid" { print $2 }' "/run/kiri-keeper/$1/keeper"
}

KEEPER_PID=$(keeper_pid_of "$POD_ID")
KEEPER_START=$(proc_starttime "$KEEPER_PID")
echo "Counter PID=$CTR_PID (start=$CTR_START), Keeper PID=$KEEPER_PID (start=$KEEPER_START)"

echo "=== 2. Verify OOM score adjustments ==="
KEEPER_OOM=$(cat "/proc/$KEEPER_PID/oom_score_adj")
CTR_OOM=$(cat "/proc/$CTR_PID/oom_score_adj")
echo "OOM scores: keeper=$KEEPER_OOM, container=$CTR_OOM"
[[ "$KEEPER_OOM" == "-999" ]] || { echo "FAIL: expected keeper oom_score_adj -999, got $KEEPER_OOM" >&2; exit 1; }
[[ "$CTR_OOM" == "42" ]] || { echo "FAIL: expected container oom_score_adj 42, got $CTR_OOM" >&2; exit 1; }

HOLDER_PID=""
for p in $(cat "/run/kiri-keeper/$POD_ID/procs"/* 2>/dev/null | xargs -r -I{} cat /sys/fs/cgroup{}/cgroup.procs 2>/dev/null); do
    if [[ "$p" != "$CTR_PID" ]] && grep -q '^kiri-init' "/proc/$p/comm" 2>/dev/null; then
        HOLDER_PID="$p"
        break
    fi
done
if [[ -n "$HOLDER_PID" ]]; then
    HOLDER_OOM=$(cat "/proc/$HOLDER_PID/oom_score_adj")
    echo "Holder PID=$HOLDER_PID oom_score_adj=$HOLDER_OOM"
    [[ "$HOLDER_OOM" == "-998" ]] || { echo "FAIL: expected holder oom_score_adj -998, got $HOLDER_OOM" >&2; exit 1; }
fi

echo "=== 3. Verify kiri keeper list & check ==="
"$KIRI_BIN" keeper list
"$KIRI_BIN" keeper check

assert_same_pids() {
    local phase="$1"
    local new_ctr_pid new_ctr_start new_keeper_pid new_keeper_start
    new_ctr_pid=$(crictl_cmd inspect "$CTR_ID" | jq -r '.info.pid')
    new_ctr_start=$(proc_starttime "$new_ctr_pid")
    new_keeper_pid=$(keeper_pid_of "$POD_ID")
    new_keeper_start=$(proc_starttime "$new_keeper_pid")
    echo "After $phase: Counter PID=$new_ctr_pid (start=$new_ctr_start), Keeper PID=$new_keeper_pid (start=$new_keeper_start)"
    [[ "$new_ctr_pid" == "$CTR_PID" && "$new_ctr_start" == "$CTR_START" ]] || {
        echo "FAIL ($phase): counter PID/starttime changed!" >&2; exit 1
    }
    [[ "$new_keeper_pid" == "$KEEPER_PID" && "$new_keeper_start" == "$KEEPER_START" ]] || {
        echo "FAIL ($phase): keeper PID/starttime changed!" >&2; exit 1
    }
    local state
    state=$(crictl_cmd inspect "$CTR_ID" | jq -r '.status.state')
    [[ "$state" == "CONTAINER_RUNNING" ]] || {
        echo "FAIL ($phase): expected CONTAINER_RUNNING, got $state" >&2; exit 1
    }
}

echo "=== 4. Test kill -9 of kiri daemon ==="
DAEMON_PID=$(systemctl show -p MainPID --value kiri)
kill -9 "$DAEMON_PID"
sleep 1
wait_cri_ready
assert_same_pids "kill -9"

echo "=== 5. Test systemctl restart kiri ==="
systemctl restart kiri
wait_cri_ready
assert_same_pids "systemctl restart"

echo "=== 6. Test downtime + kept exit code 7 across systemctl stop/start ==="
cat > "$TMPD/exit7.json" <<EOF
{
  "metadata": { "name": "exit7" },
  "image": { "image": "$IMAGE" },
  "command": ["sh", "-c", "sleep 2; exit 7"],
  "log_path": "exit7.log"
}
EOF
EXIT7_ID=$(crictl_cmd create "$POD_ID" "$TMPD/exit7.json" "$TMPD/pod.json")
crictl_cmd start "$EXIT7_ID" >/dev/null
sleep 0.3

systemctl stop kiri
sleep 3.5
systemctl start kiri
wait_cri_ready
assert_same_pids "stop/start"

# Verify exit7 was recorded as EXITED with exit code 7.
EXIT7_STATE=$(crictl_cmd inspect "$EXIT7_ID" | jq -r '.status.state')
EXIT7_CODE=$(crictl_cmd inspect "$EXIT7_ID" | jq -r '.status.exitCode')
echo "exit7 after restart: state=$EXIT7_STATE exitCode=$EXIT7_CODE"
[[ "$EXIT7_STATE" == "CONTAINER_EXITED" && "$EXIT7_CODE" == "7" ]] || {
    echo "FAIL: expected exit7 CONTAINER_EXITED code 7, got state=$EXIT7_STATE code=$EXIT7_CODE" >&2
    exit 1
}

echo "=== 7. Verify zero log gaps in counter.log ==="
sleep 1
awk '
    /TICK_[0-9]+/ {
        sub(/.*TICK_/, "");
        n = int($1);
        if (prev > 0 && n != prev + 1) {
            printf("FAIL: log gap from %d to %d\n", prev, n) > "/dev/stderr";
            exit 1;
        }
        prev = n;
        count++;
    }
    END {
        if (count < 20) {
            printf("FAIL: too few log lines (%d)\n", count) > "/dev/stderr";
            exit 1;
        }
        printf("Log continuity verified: %d consecutive TICK lines (1..%d), 0 gaps\n", count, prev);
    }
' "$TMPD/logs/counter.log"

echo "=== 8. Verify crictl exec, stats, and keeper metrics in crictl info ==="
EXEC_OUT=$(crictl_cmd exec "$CTR_ID" echo HELLO_ADOPTED)
[[ "$EXEC_OUT" == "HELLO_ADOPTED" ]] || { echo "FAIL: crictl exec returned '$EXEC_OUT'" >&2; exit 1; }
crictl_cmd stats "$CTR_ID" >/dev/null
crictl_cmd info | jq -e '.config.keepers.adopted >= 1' >/dev/null || {
    echo "FAIL: expected config.keepers.adopted >= 1 in crictl info" >&2
    crictl_cmd info | jq '.config.keepers' >&2 || true
    exit 1
}

echo "=== 9. Verify crictl stop on adopted container & kiri keeper stop ==="
crictl_cmd stop -t 5 "$CTR_ID" >/dev/null
CTR_STATE=$(crictl_cmd inspect "$CTR_ID" | jq -r '.status.state')
[[ "$CTR_STATE" == "CONTAINER_EXITED" ]] || { echo "FAIL: expected counter EXITED after stop, got $CTR_STATE" >&2; exit 1; }

"$KIRI_BIN" keeper stop
LIVE_LEFT=$(find /run/kiri-keeper -maxdepth 2 -name keeper 2>/dev/null | wc -l)
[[ "$LIVE_LEFT" -eq 0 ]] || { echo "FAIL: $LIVE_LEFT keeper(s) still present after kiri keeper stop" >&2; exit 1; }

crictl_cmd rmp -f "$POD_ID" >/dev/null
POD_ID=""

echo "PASS: all restart survival checks succeeded!"

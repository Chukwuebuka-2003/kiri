#!/usr/bin/env bash
# Storage checks for the containerd API's content store (DESIGN.md 7, 3.6):
#
#   leak        pull and remove through ctr, docker and crictl in a loop,
#               then collect: no orphan blobs, ingests or leases, and the
#               blob directory back to its starting size.
#   efficiency  pull one image through docker, ctr and crictl: the layers
#               are stored once.
#   tasks       containers, tasks and snapshots made and removed in a loop
#               (ctr run --rm, c create/rm, run -d/kill/rm, snapshots
#               prepare/rm), then the image removed and collected: no
#               snapshot, container, rootfs view or guest writable layer
#               (Linux) left, blobs back to the start.
#
#   KIRI_STATE=~/.kiri-ctrd KIRI_DATA="$HOME/Library/Application Support/Kiri Ctrd" tests/containerd/storage.sh leak
#   CONTAINERD_ADDRESS=/run/kiri/cri.sock DOCKER_HOST=unix:///run/kiri/docker.sock KIRI_DATA=/var/lib/kiri tests/containerd/storage.sh efficiency
#
# Needs ctr and crictl ($CTR, $CRICTL, or in $KIRI_CTRD_TOOLS as smoke.sh
# builds them). Images it uses are removed afterwards; images that were
# there before are left alone.
set -uo pipefail

STATE=${KIRI_STATE:-$HOME/.kiri}
export CONTAINERD_ADDRESS=${CONTAINERD_ADDRESS:-$STATE/run/cri.sock}
CRI_ENDPOINT=${CRI_ENDPOINT:-unix://$CONTAINERD_ADDRESS}
export DOCKER_HOST=${DOCKER_HOST:-unix://$STATE/run/docker.sock}
unset DOCKER_CONTEXT
TOOLS=${KIRI_CTRD_TOOLS:-$HOME/.cache/kiri-containerd-tools}
CTR=${CTR:-$TOOLS/ctr} CRICTL=${CRICTL:-$TOOLS/crictl}
case "$(uname -s)" in
  Darwin) DATA=${KIRI_DATA:-$HOME/Library/Application Support/Kiri} ;;
  *) DATA=${KIRI_DATA:-/var/lib/kiri} ;;
esac
BLOBS="$DATA/blobs"
INGEST="$DATA/tmp/ingest"
LOOPS=${LOOPS:-5}
crictl() { "$CRICTL" --runtime-endpoint "$CRI_ENDPOINT" --image-endpoint "$CRI_ENDPOINT" "$@" 2>/dev/null; }

# Blob files and their bytes (apparent size, so the numbers are exact).
blobs() { find "$BLOBS" -type f 2>/dev/null | wc -l | tr -d ' '; }
bytes() { find "$BLOBS" -type f -print0 2>/dev/null | xargs -0 stat -f %z 2>/dev/null | awk '{s+=$1} END {print s+0}' || true; }
[ "$(uname -s)" = Darwin ] || bytes() { find "$BLOBS" -type f -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}'; }
disk() { du -sk "$BLOBS" 2>/dev/null | awk '{print $1 * 1024}'; }
ingests() { find "$INGEST" -type f 2>/dev/null | wc -l | tr -d ' '; }
leases() { local n=0; for s in $("$CTR" ns ls -q 2>/dev/null); do n=$((n + $("$CTR" -n "$s" leases ls -q 2>/dev/null | grep -c .))); done; echo $n; }
# Collect now: deleting a lease with --sync runs the collector.
collect() { "$CTR" -n kiri-storage leases create --id kiri-storage-gc >/dev/null 2>&1; "$CTR" -n kiri-storage leases rm --sync kiri-storage-gc >/dev/null 2>&1; }
snapshots() { local n=0; for s in $("$CTR" ns ls -q 2>/dev/null); do n=$((n + $("$CTR" -n "$s" snapshots ls 2>/dev/null | tail -n +2 | grep -c .))); done; echo $n; }
containers() { local n=0; for s in $("$CTR" ns ls -q 2>/dev/null); do [ "$s" = moby ] || n=$((n + $("$CTR" -n "$s" c ls -q 2>/dev/null | grep -c .))); done; echo $n; }
# Rootfs views beside the socket (a namespace's directory goes with the
# namespace), and (Linux, where the agent's data is
# the host's) writable layers in the agent's containers directory.
VIEWS="$(dirname "$CONTAINERD_ADDRESS")/rootfs-view"
views() { find "$VIEWS" -mindepth 2 -maxdepth 2 2>/dev/null | wc -l | tr -d ' '; }
writable() { [ -d /var/lib/kiri/containers ] && find /var/lib/kiri/containers -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ' || echo -; }
show() { printf '%-28s blobs %6s  bytes %13s  on disk %13s  ingests %3s  leases %3s  snapshots %3s  containers %3s  views %3s  writable %3s\n' "$1" "$(blobs)" "$(bytes)" "$(disk)" "$(ingests)" "$(leases)" "$(snapshots)" "$(containers)" "$(views)" "$(writable)"; }

[ -d "$BLOBS" ] || { echo "no blob directory at $BLOBS (set KIRI_DATA)"; exit 2; }
[ -S "$CONTAINERD_ADDRESS" ] || { echo "no socket at $CONTAINERD_ADDRESS"; exit 2; }

case "${1:-}" in
leak)
  A=${A:-docker.io/library/busybox:1.36} B=${B:-docker.io/library/alpine:3.20}
  for i in "$A" "$B"; do
    if docker image inspect "$i" >/dev/null 2>&1; then echo "$i is in Docker already; pick another (A=, B=)"; exit 2; fi
  done
  collect
  show "baseline"
  b0=$(blobs) y0=$(bytes) i0=$(ingests) l0=$(leases)
  for n in $(seq "$LOOPS"); do
    "$CTR" -n kiri-storage images pull "$A" >/dev/null 2>&1 || echo "ctr pull failed"
    "$CTR" -n kiri-storage images pull --all-platforms "$B" >/dev/null 2>&1 || echo "ctr pull --all-platforms failed"
    docker pull -q "$A" >/dev/null || echo "docker pull failed"
    crictl pull "$B" >/dev/null || echo "crictl pull failed"
    "$CTR" -n kiri-storage images export "${TMPDIR:-/tmp}/kiri-storage.tar" "$A" >/dev/null 2>&1
    "$CTR" -n kiri-storage2 images import "${TMPDIR:-/tmp}/kiri-storage.tar" >/dev/null 2>&1
    # A pull cut off half way: its ingest is left for the collector.
    "$CTR" -n kiri-storage-cut images pull docker.io/library/node:22-alpine >/dev/null 2>&1 & p=$!; sleep 1; kill $p 2>/dev/null; wait $p 2>/dev/null
    [ "$n" = 1 ] && show "after the first round"
    "$CTR" -n kiri-storage images rm "$A" "$B" >/dev/null 2>&1
    "$CTR" -n kiri-storage2 images rm "$A" >/dev/null 2>&1
    docker rmi -f "$A" >/dev/null 2>&1
    crictl rmi "$B" >/dev/null
    rm -f "${TMPDIR:-/tmp}/kiri-storage.tar"
  done
  show "after $LOOPS rounds, removed"
  # A killed ctr leaves its lease (24 h gc.expire), as with containerd: it
  # holds what it names until then. Count them, end them, and collect.
  cut=$("$CTR" -n kiri-storage-cut leases ls -q 2>/dev/null | grep -c .)
  cutimg=$("$CTR" -n kiri-storage-cut images ls -q 2>/dev/null | grep -c .)
  echo "cut-off pulls: $cut leases left by the killed ctr (expiring in 24 h), $cutimg images recorded"
  for l in $("$CTR" -n kiri-storage-cut leases ls -q 2>/dev/null); do "$CTR" -n kiri-storage-cut leases rm "$l" >/dev/null 2>&1; done
  collect
  show "after collection"
  b1=$(blobs) y1=$(bytes) i1=$(ingests) l1=$(leases)
  orphans=$(( b1 - b0 ))
  echo "blobs: $b0 -> $b1 ($orphans more), bytes: $y0 -> $y1 ($(( y1 - y0 )) more), ingests: $i0 -> $i1, leases: $l0 -> $l1"
  "$CTR" ns rm kiri-storage kiri-storage2 kiri-storage-cut >/dev/null 2>&1
  [ "$i1" -le "$i0" ] || echo "note: $((i1 - i0)) ingests left by the cut-off pulls (collected once idle for 10 minutes)"
  if [ "$b1" = "$b0" ] && [ "$y1" = "$y0" ] && [ "$l1" = "$l0" ] && [ "$i1" -le "$i0" ] && [ "$cutimg" = 0 ]; then echo "PASS no leak"; else echo "FAIL leak"; exit 1; fi
  ;;
efficiency)
  I=${I:-docker.io/library/nginx:1.27-alpine}
  docker image inspect "$I" >/dev/null 2>&1 && { echo "$I is in Docker already; pick another (I=)"; exit 2; }
  collect
  y0=$(bytes) d0=$(disk)
  show "baseline"
  docker pull -q "$I" >/dev/null && show "docker pull"
  y1=$(bytes)
  "$CTR" -n kiri-eff images pull "$I" >/dev/null 2>&1 && show "+ ctr -n kiri-eff pull"
  y2=$(bytes)
  crictl pull "$I" >/dev/null && show "+ crictl pull (k8s.io)"
  y3=$(bytes) d3=$(disk)
  layers=$(docker image inspect -f '{{len .RootFS.Layers}}' "$I")
  echo "docker pull stored $(( y1 - y0 )) bytes; ctr then added $(( y2 - y1 )); crictl then added $(( y3 - y2 )) ($layers layers, one copy)"
  echo "on disk: $(( d3 - d0 )) bytes for the image pulled three ways"
  "$CTR" -n kiri-eff images rm --sync "$I" >/dev/null 2>&1; "$CTR" ns rm kiri-eff kiri-storage >/dev/null 2>&1
  crictl rmi "$I" >/dev/null; docker rmi -f "$I" >/dev/null 2>&1
  collect
  show "removed and collected"
  [ $(( y3 - y1 )) -lt $(( (y1 - y0) / 10 )) ] && echo "PASS one copy" || { echo "FAIL more than one copy"; exit 1; }
  ;;
tasks)
  A=${A:-docker.io/library/busybox:1.36}
  case "$(uname -m)" in arm64|aarch64) plat=linux/arm64 ;; *) plat=linux/amd64 ;; esac
  c() { "$CTR" -n kiri-storage3 "$@"; }
  collect
  show "baseline"
  b0=$(blobs) s0=$(snapshots) c0=$(containers) v0=$(views) w0=$(writable) l0=$(leases)
  c images pull --platform "$plat" "$A" >/dev/null 2>&1 || echo "ctr pull failed"
  top=$(c snapshots ls 2>/dev/null | awk 'NR>1 {print $1}' | tail -1)
  for n in $(seq "$LOOPS"); do
    c run --rm --null-io --platform "$plat" "$A" "r$n" true >/dev/null 2>&1 || echo "ctr run --rm failed"
    c run --rm --log-uri "file://${TMPDIR:-/tmp}/kiri-storage3.log" --platform "$plat" "$A" "l$n" sh -c 'echo x > /x; echo ok' >/dev/null 2>&1 || echo "ctr run --log-uri failed"
    c c create "$A" "k$n" true >/dev/null 2>&1 || echo "ctr c create failed"
    c c rm "k$n" >/dev/null 2>&1 || echo "ctr c rm failed"
    c run -d --null-io --platform "$plat" "$A" "d$n" sleep 60 >/dev/null 2>&1 || echo "ctr run -d failed"
    c t kill -s SIGKILL "d$n" >/dev/null 2>&1
    for i in 1 2 3 4 5 6 7 8 9 10; do c t ls 2>/dev/null | grep -q "d$n .*STOPPED" && break; sleep 0.3; done
    c t rm "d$n" >/dev/null 2>&1 || echo "ctr t rm failed"
    c c rm "d$n" >/dev/null 2>&1 || echo "ctr c rm (after a task) failed"
    c snapshots prepare "p$n" "$top" >/dev/null 2>&1 || echo "ctr snapshots prepare failed"
    c snapshots view "v$n" "$top" >/dev/null 2>&1 || echo "ctr snapshots view failed"
    c snapshots mounts /tmp "v$n" >/dev/null 2>&1
    c snapshots rm "p$n" "v$n" >/dev/null 2>&1 || echo "ctr snapshots rm failed"
    [ "$n" = 1 ] && show "after the first round"
  done
  show "after $LOOPS rounds"
  c images rm --sync "$A" >/dev/null 2>&1
  rm -f "${TMPDIR:-/tmp}/kiri-storage3.log"
  collect
  show "image removed, collected"
  b1=$(blobs) s1=$(snapshots) c1=$(containers) v1=$(views) w1=$(writable) l1=$(leases)
  "$CTR" ns rm kiri-storage3 kiri-storage >/dev/null 2>&1
  echo "blobs $b0 -> $b1, snapshots $s0 -> $s1, containers $c0 -> $c1, views $v0 -> $v1, writable $w0 -> $w1, leases $l0 -> $l1"
  if [ "$b1" = "$b0" ] && [ "$s1" = "$s0" ] && [ "$c1" = "$c0" ] && [ "$v1" = "$v0" ] && [ "$w1" = "$w0" ] && [ "$l1" = "$l0" ]; then echo "PASS no leak"; else echo "FAIL leak"; exit 1; fi
  ;;
*) echo "usage: $0 leak|efficiency|tasks"; exit 2 ;;
esac

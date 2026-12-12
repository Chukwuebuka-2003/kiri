#!/usr/bin/env bash
# containerd API smoke test, phases 1 to 5: real ctr, crictl and critest against
# Kiri's CRI socket, cri.sock, which serves the containerd API too, plus the
# probe (tests/containerd/probe), which sends crafted requests no CLI would.
# Run it against a running daemon;
# use a Kiri Dev (or feature) app's daemon so the installed Kiri is not
# touched:
#
#   tests/containerd/smoke.sh                       # ~/.kiri/run/cri.sock
#   KIRI_STATE=~/.kiri-dev tests/containerd/smoke.sh
#   CONTAINERD_ADDRESS=/run/kiri/cri.sock DOCKER_HOST=unix:///run/kiri/docker.sock tests/containerd/smoke.sh
#
# The tools are built from the pinned upstream tags with Go (no binaries in
# the repository): containerd v2.4.2 (ctr), cri-tools v1.37.0 (crictl,
# critest), into $KIRI_CTRD_TOOLS (default ~/.cache/kiri-containerd-tools),
# from sources in $UPSTREAM if given, else shallow clones there. Or point
# CTR, CRICTL and CRITEST at binaries you have.
#
# Windows (Git Bash): CONTAINERD_ADDRESS='\\.\pipe\kiri-cri' and
# CRI_ENDPOINT=npipe:////./pipe/kiri-cri, with Windows builds of the
# tools.
set -uo pipefail

STATE=${KIRI_STATE:-$HOME/.kiri}
export CONTAINERD_ADDRESS=${CONTAINERD_ADDRESS:-$STATE/run/cri.sock}
CRI_ENDPOINT=${CRI_ENDPOINT:-unix://$CONTAINERD_ADDRESS}
export DOCKER_HOST=${DOCKER_HOST:-unix://$STATE/run/docker.sock}
unset DOCKER_CONTEXT
TOOLS=${KIRI_CTRD_TOOLS:-$HOME/.cache/kiri-containerd-tools}
HERE=$(cd "$(dirname "$0")" && pwd)
CTRD_TAG=v2.4.2 CRITOOLS_TAG=v1.37.0
IMAGE=${IMAGE:-alpine:3.21}

tools() {
  [ -n "${CTR:-}" ] && [ -n "${CRICTL:-}" ] && [ -n "${CRITEST:-}" ] && return
  mkdir -p "$TOOLS"
  local up=${UPSTREAM:-$TOOLS/src}
  clone() { [ -d "$up/$2" ] || git clone -q --depth 1 --branch "$3" "https://github.com/$1" "$up/$2"; }
  if [ ! -x "$TOOLS/ctr" ]; then
    clone containerd/containerd containerd $CTRD_TAG && (cd "$up/containerd" && go build -o "$TOOLS/ctr" ./cmd/ctr) || { echo "cannot build ctr"; exit 2; }
  fi
  if [ ! -x "$TOOLS/crictl" ] || [ ! -x "$TOOLS/critest" ]; then
    clone kubernetes-sigs/cri-tools cri-tools $CRITOOLS_TAG && (cd "$up/cri-tools" && go build -o "$TOOLS/crictl" ./cmd/crictl && go test -c -o "$TOOLS/critest" ./cmd/critest) || { echo "cannot build crictl/critest"; exit 2; }
  fi
  CTR=${CTR:-$TOOLS/ctr} CRICTL=${CRICTL:-$TOOLS/crictl} CRITEST=${CRITEST:-$TOOLS/critest}
}
tools

PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -8 | sed 's/^/    /'; }
# t NAME WANT CMD...: CMD's output (stdout and stderr) contains WANT, and it succeeded.
t() {
  local name=$1 want=$2 out; shift 2
  if out=$("$@" 2>&1) && [[ "$out" == *"$want"* ]]; then ok "$name"; else no "$name" "$out"; fi
}
# f NAME WANT CMD...: CMD fails, saying WANT.
f() {
  local name=$1 want=$2 out; shift 2
  if ! out=$("$@" 2>&1) && [[ "$out" == *"$want"* ]]; then ok "$name"; else no "$name" "$out"; fi
}
crictl() { "$CRICTL" --runtime-endpoint "$CRI_ENDPOINT" --image-endpoint "$CRI_ENDPOINT" "$@"; }

echo "containerd API at $CONTAINERD_ADDRESS"
[ -S "$CONTAINERD_ADDRESS" ] || [[ "$CONTAINERD_ADDRESS" == *pipe* ]] || { echo "no socket: start a Kiri daemon first"; exit 2; }

# The socket: the user's alone (macOS) or root's and the socket group's (Linux).
case "$(uname -s)" in
  Darwin) t "socket is 0600" "srw-------" ls -l "$CONTAINERD_ADDRESS"
    t "run dir is 0700" "drwx------" ls -ld "$(dirname "$CONTAINERD_ADDRESS")" ;;
  Linux) [ -n "${KIRI_SOCKET_GROUP:-}" ] && t "socket is 0660 to the group" "srw-rw----" ls -l "$CONTAINERD_ADDRESS" ;;
esac

# Version, Introspection
t "ctr version" "+kiri." "$CTR" version
t "ctr version: server UUID" "UUID: " "$CTR" version
out=$("$CTR" plugins ls 2>&1)
for p in cri content images leases transfer streaming; do
  echo "$out" | grep -Eq "^io.containerd.grpc.v1 +$p " && ok "ctr plugins ls: $p" || no "ctr plugins ls: $p" "$out"
done
out=$("$CTR" plugins ls 2>&1)
if [ "$(echo "$out" | tail -n +2 | grep -vc ' ok *$')" = 0 ]; then ok "every plugin ok (no init_err)"; else no "every plugin ok (no init_err)" "$out"; fi
t "ctr plugins ls with a filter" "events" "$CTR" plugins ls 'id==events'

# Namespaces
ns=kiri-smoke-$$
t "ctr ns ls: moby and k8s.io always" "moby" "$CTR" ns ls -q
t "ctr ns ls: k8s.io" "k8s.io" "$CTR" ns ls -q
t "ctr ns create" "" "$CTR" ns create "$ns" a=b
t "ctr ns label" "" "$CTR" ns label "$ns" c=d
t "ctr ns ls shows labels" "a=b,c=d" "$CTR" ns ls
t "ctr ns rm" "$ns" "$CTR" ns rm "$ns"
out=$("$CTR" ns ls -q 2>&1); [[ "$out" != *"$ns"* ]] && ok "ctr ns rm: gone" || no "ctr ns rm: gone" "$out"
f "ctr ns create twice refused" "already exists" sh -c "'$CTR' ns create $ns-x && '$CTR' ns create $ns-x; r=\$?; '$CTR' ns rm $ns-x >/dev/null; exit \$r"
f "ctr ns rm moby refused" "cannot be deleted" "$CTR" ns rm moby
f "ctr ns create ../etc refused" "must match" "$CTR" ns create ../etc
f "namespace header ../etc refused" "must match" "$CTR" -n ../etc ns ls

# Events: what docker does shows up in moby, in order.
events=$(mktemp)
"$CTR" events 'namespace==moby' >"$events" 2>&1 &
ev=$!
sleep 1
docker run --rm "$IMAGE" sh -c 'exit 3' >/dev/null 2>&1
docker run -d --name "$ns" "$IMAGE" sleep 30 >/dev/null && docker exec "$ns" true && docker rm -f "$ns" >/dev/null
sleep 1
kill "$ev" 2>/dev/null; wait "$ev" 2>/dev/null
topics=$(awk '{print $6}' "$events" | tr '\n' ' ')
want="/containers/create /tasks/create /tasks/start /tasks/exit /tasks/delete /containers/delete /containers/create /tasks/create /tasks/start /tasks/exec-added /tasks/exec-started /tasks/exit /tasks/exit /tasks/delete /containers/delete"
# Image events may come first (a pull); compare from the first container event.
got=${topics#*"/images/create "}
[[ "$got" == "$want"* ]] && ok "ctr events: docker run, exec, rm in moby, in order" || no "ctr events: docker run, exec, rm in moby, in order" "got:  $got
want: $want"
grep -q '"exit_status":3' "$events" && ok "ctr events: exit status carried" || no "ctr events: exit status carried" "$(cat "$events")"
"$CTR" events 'topic=="/tasks/exit"' >"$events" 2>&1 &
ev=$!
sleep 1
docker run --rm "$IMAGE" true >/dev/null 2>&1
sleep 1
kill "$ev" 2>/dev/null; wait "$ev" 2>/dev/null
[ "$(awk '{print $6}' "$events" | sort -u)" = "/tasks/exit" ] && ok "ctr events with a topic filter" || no "ctr events with a topic filter" "$(cat "$events")"
rm -f "$events"

# CRI
t "crictl version" "RuntimeApiVersion:  v1" crictl version
t "crictl version: name" "RuntimeName:  kiri" crictl version
out=$(crictl info 2>/dev/null)
if echo "$out" | python3 -c 'import json,sys; c={x["type"]:x["status"] for x in json.load(sys.stdin)["status"]["conditions"]}; sys.exit(0 if c.get("RuntimeReady") and c.get("NetworkReady") else 1)'; then ok "crictl info: RuntimeReady and NetworkReady"; else no "crictl info: RuntimeReady and NetworkReady" "$out"; fi
t "crictl imagefsinfo" "imageFilesystems" crictl imagefsinfo
t "crictl ps" "CONTAINER" crictl ps -a
critest_out=$(cd "$(mktemp -d)" && "$CRITEST" --runtime-endpoint="$CRI_ENDPOINT" --image-endpoint="$CRI_ENDPOINT" --ginkgo.focus='Runtime info' --ginkgo.no-color 2>&1)
[[ "$critest_out" == *"2 Passed | 0 Failed"* ]] && ok "critest: Runtime info (2 specs)" || no "critest: Runtime info (2 specs)" "$(echo "$critest_out" | tail -8)"

# Phase 2: content, images, leases, transfer, and the CRI's images.
SMALL=${SMALL:-docker.io/library/busybox:1.37}
p2=kiri-smoke2-$$
c() { "$CTR" -n "$p2" "$@"; }
t "ctr images pull" "saved" c images pull "$SMALL"
t "ctr images ls" "$SMALL" c images ls
t "ctr images check: complete" "complete (" sh -c "'$CTR' -n $p2 images check 2>/dev/null; true"
layer=$(c content ls 2>/dev/null | awk '/containerd.io\/uncompressed/ {print $1; exit}')
[ -n "$layer" ] && ok "ctr content ls: the layer, labelled" || no "ctr content ls: the layer, labelled" "$(c content ls 2>&1)"
got=$(c content get "$layer" 2>/dev/null | shasum -a 256 | awk '{print "sha256:"$1}')
[ "$got" = "$layer" ] && ok "ctr content get: the bytes match the digest" || no "ctr content get: the bytes match the digest" "$got"
t "ctr content ls: gc.ref labels from the manifest" "containerd.io/gc.ref.content.l.0=" c content ls
echo "kiri smoke $$" > "${TMPDIR:-/tmp}/$p2.txt"
want=sha256:$(shasum -a 256 "${TMPDIR:-/tmp}/$p2.txt" | awk '{print $1}')
t "ctr content ingest" "" sh -c "'$CTR' -n $p2 content ingest --expected-digest $want $p2-ref < '${TMPDIR:-/tmp}/$p2.txt'"
t "ctr content ls shows what was ingested" "$want" c content ls
f "ctr content ingest with a wrong digest refused" "" sh -c "'$CTR' -n $p2 content ingest --expected-digest sha256:$(printf '0%.0s' $(seq 64)) $p2-bad < '${TMPDIR:-/tmp}/$p2.txt'"
# As in containerd, a refused commit leaves its ingest for a retry (the
# collector takes it once idle); the committed one is gone.
out=$(c content active 2>&1); [ "$(echo "$out" | tail -n +2 | awk '{print $1}' | tr '\n' ' ')" = "$p2-bad " ] && ok "ctr content active: only the refused ingest is left" || no "ctr content active: only the refused ingest is left" "$out"
t "ctr content rm" "" c content rm "$want"
f "ctr content get after rm" "not found" c content get "$want"
rm -f "${TMPDIR:-/tmp}/$p2.txt"
archive="${TMPDIR:-/tmp}/$p2.tar"
t "ctr images export" "" c images export "$archive" "$SMALL"
t "export is an OCI layout with a Docker manifest" "manifest.json" tar tf "$archive"
t "ctr images import (another namespace)" "saved" "$CTR" -n "$p2-in" images import "$archive"
t "ctr images import: the image is there" "$SMALL" "$CTR" -n "$p2-in" images ls -q
t "docker load reads ctr's export" "Loaded image" docker load -i "$archive"
t "ctr images tag" "" c images tag "$SMALL" "docker.io/library/kiri-smoke:$$"
t "ctr images ls: the tag" "kiri-smoke:$$" c images ls -q
t "ctr leases create" "$p2-lease" c leases create --id "$p2-lease" --expires 1h
t "ctr leases ls" "$p2-lease" c leases ls
t "ctr leases rm" "" c leases rm "$p2-lease"
t "ctr images rm" "" c images rm --sync "$SMALL" "docker.io/library/kiri-smoke:$$"
out=$(c images ls -q 2>&1); [ -z "$out" ] && ok "ctr images rm: none left" || no "ctr images rm: none left" "$out"
out=$(c content ls -q 2>&1); [ -z "$out" ] && ok "after rm --sync, the namespace holds no content" || no "after rm --sync, the namespace holds no content" "$out"
"$CTR" -n "$p2-in" images rm --sync "$SMALL" >/dev/null 2>&1
"$CTR" ns rm "$p2" "$p2-in" >/dev/null 2>&1
rm -f "$archive"

# moby is Docker's: the same images, both ways.
docker pull -q "$SMALL" >/dev/null 2>&1
norm() { python3 -c 'import sys
for l in sys.stdin:
  r=l.strip()
  if not r or "<none>" in r: continue
  n,t=r.rsplit(":",1) if ":" in r.split("/")[-1] else (r,"latest")
  if "/" not in n: n="library/"+n
  if "." not in n.split("/")[0] and ":" not in n.split("/")[0] and n.split("/")[0]!="localhost": n="docker.io/"+n
  print(n+":"+t)' | sort; }
dk=$(docker images --format '{{.Repository}}:{{.Tag}}' | norm)
# An untagged image that keeps its repository digest is name@digest to ctr
# and <none> to docker, as with Docker's containerd image store.
ct=$("$CTR" -n moby images ls -q | grep -v -e '^moby-dangling@' -e '@sha256:' | sort)
[ "$dk" = "$ct" ] && ok "ctr -n moby images ls matches docker images ($(echo "$dk" | wc -l | tr -d ' ') images)" || no "ctr -n moby images ls matches docker images" "docker: $dk
ctr:    $ct"
t "ctr -n moby images pull is a docker pull" "saved" "$CTR" -n moby images pull docker.io/library/busybox:1.36
t "docker images lists what ctr pulled into moby" "busybox:1.36" docker images --format '{{.Repository}}:{{.Tag}}'
t "ctr -n moby images rm is docker rmi" "" "$CTR" -n moby images rm docker.io/library/busybox:1.36
f "docker image inspect after ctr rm" "No such image" docker image inspect busybox:1.36

# CRI images
t "crictl pull" "Image is up to date" crictl pull "$SMALL"
t "crictl images" "$(echo "$SMALL" | sed 's|docker.io/library/||; s|:.*||')" crictl images
t "crictl inspecti" "\"id\": \"sha256:" crictl inspecti "$SMALL"
t "crictl images: repo digest" "@sha256:" crictl images -o json
t "crictl rmi" "Deleted" crictl rmi "$SMALL"
out=$(crictl images -q "$SMALL" 2>&1); [[ "$out" != *sha256* ]] && ok "crictl rmi: gone" || no "crictl rmi: gone" "$out"
critest_out=$(cd "$(mktemp -d)" && "$CRITEST" --runtime-endpoint="$CRI_ENDPOINT" --image-endpoint="$CRI_ENDPOINT" --ginkgo.focus='Image Manager' --ginkgo.no-color 2>&1)
summary=$(echo "$critest_out" | grep -E '[0-9]+ Passed \| [0-9]+ Failed' | tail -1)
[[ "$summary" == *" 0 Failed"* ]] && ok "critest: Image Manager ($summary)" || no "critest: Image Manager ($summary)" "$(echo "$critest_out" | grep -E '\[FAIL\]|Expected' | head -8)"

# Phase 3: the snapshotter, containers and tasks (null IO, file logs).
p3=kiri-smoke3-$$
c3() { "$CTR" -n "$p3" "$@"; }
case "$(uname -m)" in arm64|aarch64) plat=linux/arm64 ;; *) plat=linux/amd64 ;; esac
tmp3=$(mktemp -d)
t "ctr images pull unpacks" "saved" c3 images pull --platform "$plat" "$SMALL"
t "ctr images check: unpacked" "true" sh -c "'$CTR' -n $p3 images check 2>/dev/null | tail -n +2"
t "ctr snapshots ls: the chain, committed" "Committed" c3 snapshots ls
t "ctr run --rm --null-io" "" c3 run --rm --null-io --platform "$plat" "$SMALL" "$p3-a" true
out=$(c3 run --rm --null-io --platform "$plat" "$SMALL" "$p3-b" sh -c 'exit 7' 2>&1); r=$?
[ "$r" = 7 ] && ok "ctr run --null-io: the exit status comes back" || no "ctr run --null-io: the exit status comes back" "status $r: $out"
t "ctr run --log-uri file://" "" c3 run --rm --log-uri "file://$tmp3/log" --platform "$plat" "$SMALL" "$p3-c" sh -c 'echo hello from kiri; echo to stderr >&2; id'
t "the log file has stdout" "hello from kiri" cat "$tmp3/log"
t "the log file has stderr" "to stderr" cat "$tmp3/log"
t "the image's user is root" "uid=0(root)" cat "$tmp3/log"
t "ctr run --user nobody runs as nobody (read from the rootfs view)" "" c3 run --rm --user nobody --log-uri "file://$tmp3/nobody" --platform "$plat" "$SMALL" "$p3-d" id
t "  uid 65534" "uid=65534(nobody)" cat "$tmp3/nobody"
# An image whose config says USER nobody: the client reads the rootfs view's
# /etc/passwd to make that uid 65534 (an empty view would leave it root).
docker pull -q "$SMALL" >/dev/null 2>&1
if docker run --name "$p3-nobody" "$SMALL" true >/dev/null 2>&1 && docker commit -c 'USER nobody' "$p3-nobody" "kiri-smoke-nobody:$$" >/dev/null 2>&1 && docker save -o "$tmp3/nobody.tar" "kiri-smoke-nobody:$$"; then
  t "ctr images import (an image with USER nobody)" "" c3 images import --platform "$plat" "$tmp3/nobody.tar"
  t "ctr run: the image's USER nobody runs as nobody" "" c3 run --rm --log-uri "file://$tmp3/user" --platform "$plat" "docker.io/library/kiri-smoke-nobody:$$" "$p3-u" id
  t "  uid=65534(nobody)" "uid=65534(nobody)" cat "$tmp3/user"
  c3 images rm --sync "docker.io/library/kiri-smoke-nobody:$$" >/dev/null 2>&1
  docker rmi "kiri-smoke-nobody:$$" >/dev/null 2>&1
else
  no "make an image with USER nobody" "docker commit failed"
fi
docker rm -f "$p3-nobody" >/dev/null 2>&1
t "ctr c create" "" c3 c create "$SMALL" "$p3-e" sleep 300
t "ctr c ls" "$p3-e" c3 c ls
t "ctr snapshots ls: the container's, active" "Active" c3 snapshots ls
t "ctr t start --null-io -d" "" c3 t start --null-io -d "$p3-e"
t "ctr t ls: running" "RUNNING" c3 t ls
f "ctr c rm refused while the task runs" "non stopped" c3 c rm "$p3-e"
t "ctr t kill" "" c3 t kill -s SIGKILL "$p3-e"
for _ in 1 2 3 4 5 6 7 8 9 10; do c3 t ls 2>/dev/null | grep -q STOPPED && break; sleep 0.5; done
t "ctr t ls: stopped" "STOPPED" c3 t ls
t "ctr t rm" "" c3 t rm "$p3-e"
t "ctr c rm" "" c3 c rm "$p3-e"
out=$(c3 c ls -q 2>&1); [ -z "$out" ] && ok "ctr c ls: none left" || no "ctr c ls: none left" "$out"
out=$(c3 snapshots ls 2>&1); [[ "$out" != *Active* ]] && ok "ctr c rm takes its snapshot" || no "ctr c rm takes its snapshot" "$out"
did=$(docker run -d "$SMALL" sleep 300 2>/dev/null)
t "ctr -n moby c ls shows docker's" "${did:0:12}" "$CTR" -n moby c ls
t "ctr -n moby t ls shows it running" "RUNNING" "$CTR" -n moby t ls
t "ctr -n moby t kill reaches docker's container" "" "$CTR" -n moby t kill -s SIGKILL "$did"
t "  docker sees it exit" "137" docker wait "$did"
f "ctr -n moby c rm refused (read-only)" "read-only" "$CTR" -n moby c rm "$did"
docker rm -f "$did" >/dev/null 2>&1
t "ctr images rm --sync" "" c3 images rm --sync "$SMALL"
out=$(c3 snapshots ls 2>/dev/null | tail -n +2); [ -z "$out" ] && ok "the collector takes the image's snapshots" || no "the collector takes the image's snapshots" "$out"
t "ctr ns rm: the namespace is empty" "$p3" "$CTR" ns rm "$p3"
rm -rf "$tmp3"

# Phase 4: task IO (FIFOs, a terminal), exec, pause and resume, ps, metrics.
p4=kiri-smoke4-$$
c4() { "$CTR" -n "$p4" "$@"; }
tmp4=$(mktemp -d)
# ctr makes its FIFOs in /run/containerd/fifo unless told; a user cannot.
F4=(--fifo-dir "$tmp4/fifo")
# onpty INPUT CMD...: CMD on a terminal (40x120) that INPUT is typed into.
onpty() {
  python3 -I -c '
import os, pty, sys, time, select, fcntl, termios, struct
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[2], sys.argv[2:])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
time.sleep(1)
os.write(fd, sys.argv[1].encode())
out, end = b"", time.time() + 60
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.5)
    try:
        d = os.read(fd, 4096) if r else None
    except OSError:
        break
    if d == b"":
        break
    out += d or b""
    if not r and os.waitpid(pid, os.WNOHANG)[0]:
        break
sys.stdout.write(out.decode(errors="replace").replace("\r", ""))
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st))
' "$@"
}
t "ctr images pull (phase 4)" "saved" c4 images pull --platform "$plat" "$SMALL"
out=$(c4 run "${F4[@]}" --rm "$SMALL" "$p4-a" sh -c 'echo to stdout; echo to stderr >&2; exit 3' 2>&1); r=$?
[ "$r" = 3 ] && [[ "$out" == *"to stdout"* && "$out" == *"to stderr"* ]] && ok "ctr run: stdout and stderr through FIFOs, exit 3" || no "ctr run: stdout and stderr through FIFOs, exit 3" "status $r: $out"
t "ctr run: stdin through a FIFO" "piped in" sh -c "echo 'piped in' | '$CTR' -n $p4 run --fifo-dir '$tmp4/fifo' --rm $SMALL $p4-b cat"
n=$(c4 run "${F4[@]}" --rm "$SMALL" "$p4-c" head -c 50000000 /dev/zero 2>/dev/null | wc -c | tr -d ' ')
[ "$n" = 50000000 ] && ok "ctr run: 50 MB of output, every byte" || no "ctr run: 50 MB of output, every byte" "$n bytes"
f "ctr run: a missing program fails at create" "no such file" c4 run "${F4[@]}" --rm "$SMALL" "$p4-d" /no/such/program
if command -v python3 >/dev/null; then
  out=$(onpty 'tty; stty size; echo $((6*7)); exit 5
' "$CTR" -n "$p4" run "${F4[@]}" -t --rm "$SMALL" "$p4-t" sh); r=$?
  [ "$r" = 5 ] && [[ "$out" == *"/dev/pts/"* && "$out" == *"40 120"* && "$out" == *42* ]] && ok "ctr run -t: a terminal, its size, exit 5" || no "ctr run -t: a terminal, its size, exit 5" "status $r: $out"
fi
t "ctr run -d" "" c4 run "${F4[@]}" -d "$SMALL" "$p4-e" sleep 300
out=$(c4 t exec "${F4[@]}" --exec-id x1 "$p4-e" sh -c 'echo in the exec; exit 4' 2>&1); r=$?
[ "$r" = 4 ] && [[ "$out" == *"in the exec"* ]] && ok "ctr t exec: output and exit 4" || no "ctr t exec: output and exit 4" "status $r: $out"
t "ctr t exec: stdin" "exec stdin" sh -c "echo 'exec stdin' | '$CTR' -n $p4 t exec --fifo-dir '$tmp4/fifo' --exec-id x2 $p4-e cat"
f "ctr t exec: a missing program fails at start" "no such file" c4 t exec "${F4[@]}" --exec-id x3 "$p4-e" /no/such/program
if command -v python3 >/dev/null; then
  out=$(onpty 'tty; exit 2
' "$CTR" -n "$p4" t exec "${F4[@]}" -t --exec-id x4 "$p4-e" sh); r=$?
  [ "$r" = 2 ] && [[ "$out" == *"/dev/pts/"* ]] && ok "ctr t exec -t: a terminal" || no "ctr t exec -t: a terminal" "status $r: $out"
fi
# A detached exec's FIFOs are left to the client (ctr never removes them).
c4 t exec --fifo-dir "$tmp4/detached" -d --exec-id x5 "$p4-e" sleep 200 >/dev/null 2>&1
out=$(c4 t ps "$p4-e" 2>&1); [ "$(echo "$out" | tail -n +2 | grep -c .)" -ge 2 ] && ok "ctr t ps: the task and its exec" || no "ctr t ps: the task and its exec" "$out"
t "ctr t pause" "" c4 t pause "$p4-e"
t "  paused" "PAUSED" c4 t ls
t "ctr t resume" "" c4 t resume "$p4-e"
t "  running" "RUNNING" c4 t ls
t "ctr t metrics: memory" "memory.usage" c4 t metrics "$p4-e"
t "ctr t metrics: pids" "pids.current" c4 t metrics "$p4-e"
f "ctr t checkpoint: not supported" "not" c4 t checkpoint "$p4-e"
t "ctr t kill" "" c4 t kill -s SIGKILL "$p4-e"
for _ in 1 2 3 4 5 6 7 8 9 10; do c4 t ls 2>/dev/null | grep -q STOPPED && break; sleep 0.5; done
t "ctr t rm" "" c4 t rm "$p4-e"
t "ctr c rm" "" c4 c rm "$p4-e"
c4 images rm --sync "$SMALL" >/dev/null 2>&1
t "ctr ns rm: phase 4's namespace is empty" "$p4" "$CTR" ns rm "$p4"
leftover=$(find "$tmp4/fifo" -type p 2>/dev/null | wc -l | tr -d ' ')
[ "$leftover" = 0 ] && ok "no FIFOs left behind" || no "no FIFOs left behind" "$leftover"
rm -rf "$tmp4"

# Phase 5: the CRI runtime. A pod (a holder), a container with a CRI log,
# ExecSync, streaming exec over SPDY and WebSocket, attach, port-forward,
# stats, events; stop and remove.
CRI_IMAGE=${CRI_IMAGE:-mirror.gcr.io/library/busybox:1.36}
tmp5=$(mktemp -d)
t "crictl pull (phase 5)" "Image is up to date" crictl pull "$CRI_IMAGE"
cat > "$tmp5/pod.json" <<J
{"metadata":{"name":"kiri-smoke-$$","namespace":"smoke","uid":"u-$$"},"hostname":"smoke5","log_directory":"$tmp5/logs","port_mappings":[],"linux":{}}
J
cat > "$tmp5/c.json" <<J
{"metadata":{"name":"c"},"image":{"image":"$CRI_IMAGE"},"command":["sh","-c","echo started; exec httpd -f -p 8080 -h /etc"],"log_path":"c.log","linux":{},
 "mounts":[{"container_path":"/iv","image":{"image":"$CRI_IMAGE"},"readonly":true},{"container_path":"/ivbin","image":{"image":"$CRI_IMAGE"},"image_sub_path":"bin","readonly":true}]}
J
pod=$(crictl runp "$tmp5/pod.json" 2>/dev/null)
[ -n "$pod" ] && ok "crictl runp" || no "crictl runp" "$(crictl runp "$tmp5/pod.json" 2>&1)"
t "  pod is ready" "SANDBOX_READY" crictl inspectp "$pod"
cid=$(crictl create "$pod" "$tmp5/c.json" "$tmp5/pod.json" 2>/dev/null)
[ -n "$cid" ] && ok "crictl create" || no "crictl create"
t "crictl start" "" crictl start "$cid"
t "  running" "CONTAINER_RUNNING" crictl inspect "$cid"
sleep 1
t "  CRI log on the host" "stdout F started" cat "$tmp5/logs/c.log"
t "  crictl logs" "started" crictl logs "$cid"
t "  hostname is the pod's" "smoke5" crictl exec -s "$cid" hostname
t "ExecSync: exit code and output" "e" sh -c "'$CRICTL' --runtime-endpoint '$CRI_ENDPOINT' exec -s '$cid' sh -c 'echo e; exit 3'; [ \$? != 0 ]"
t "exec over SPDY: stdin" "spdy in" sh -c "echo 'spdy in' | '$CRICTL' --runtime-endpoint '$CRI_ENDPOINT' exec -i '$cid' cat"
t "exec over WebSocket: stdin" "ws in" sh -c "echo 'ws in' | '$CRICTL' --runtime-endpoint '$CRI_ENDPOINT' exec --transport websocket -i '$cid' cat"
t "  the pod's PID namespace: the holder is 1" "1 65535" crictl exec -s "$cid" sh -c 'ps -o pid,user | sed -n 2p | tr -s " " | sed "s/^ //"'
t "image volume: the image's files" "/iv/bin/busybox" crictl exec -s "$cid" ls /iv/bin/busybox
t "  image_sub_path" "/ivbin/busybox" crictl exec -s "$cid" ls /ivbin/busybox
f "  read-only" "Read-only" crictl exec -s "$cid" touch /iv/x
t "crictl stats" "c " crictl stats --id "$cid"
port=$(( (RANDOM % 2000) + 42000 ))
"$CRICTL" --runtime-endpoint "$CRI_ENDPOINT" port-forward "$pod" "$port:8080" >/dev/null 2>&1 &
pf=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do curl -s "http://127.0.0.1:$port/hostname" >/dev/null 2>&1 && break; sleep 0.5; done
t "crictl port-forward (SPDY)" "smoke5" curl -s "http://127.0.0.1:$port/hostname"
kill $pf 2>/dev/null; wait $pf 2>/dev/null
t "host PID namespace pod starts and stops" "" sh -c "sed 's/\"linux\":{}/\"linux\":{\"security_context\":{\"namespace_options\":{\"pid\":2}}}/; s/kiri-smoke-/kiri-smoke-pid-/' '$tmp5/pod.json' > '$tmp5/pod2.json'; hp=\$('$CRICTL' --runtime-endpoint '$CRI_ENDPOINT' runp '$tmp5/pod2.json') && '$CRICTL' --runtime-endpoint '$CRI_ENDPOINT' stopp \"\$hp\" && '$CRICTL' --runtime-endpoint '$CRI_ENDPOINT' rmp \"\$hp\""
t "crictl stop" "" crictl stop -t 2 "$cid"
t "  exited" "CONTAINER_EXITED" crictl inspect "$cid"
t "crictl rm" "" crictl rm "$cid"
t "crictl stopp" "" crictl stopp "$pod"
t "crictl rmp" "" crictl rmp "$pod"
out=$(crictl pods -q 2>&1); [[ "$out" != *"$pod"* ]] && ok "  pod gone" || no "  pod gone" "$out"
t "  no k8s.io task left" "" sh -c "! '$CTR' -n k8s.io t ls -q | grep -q '$cid'"
rm -rf "$tmp5"

# Crafted requests: limits, validation, Unimplemented.
probe=${PROBE:-}
if [ -z "$probe" ] && command -v go >/dev/null; then
  probe="$TOOLS/probe"
  (cd "$HERE/probe" && go build -o "$probe" .) || probe=""
fi
if [ -n "$probe" ]; then
  while read -r line; do
    case "$line" in PASS*) ok "probe: ${line#PASS }" ;; FAIL*) no "probe: ${line#FAIL }" ;; esac
  done < <("$probe" -address "$CONTAINERD_ADDRESS" 2>&1)
else
  no "probe" "no Go to build tests/containerd/probe (or set PROBE)"
fi

t "daemon still answers" "+kiri." "$CTR" version
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

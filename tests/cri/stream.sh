#!/usr/bin/env bash
# CRI list streaming (KEP-5825) and UpdatePodSandboxResources, against a
# running Kiri daemon. Each of the six Stream* calls must return exactly the
# items its List twin returns, in messages of 1 to 100 items, and no message
# at all for an empty list. UpdatePodSandboxResources must record the pod's
# new resources and answer OK. Makes N pods (default 120), each running one
# container, and N images, and removes them again.
#
#   CONTAINERD_ADDRESS=/run/kiri/containerd.sock tests/cri/stream.sh
#
# Tools: grpcurl (GRPCURL, else built with Go at the pinned tag into
# $KIRI_CTRD_TOOLS), crictl and ctr (CRICTL and CTR, as in
# tests/containerd/smoke.sh), jq and python3.
set -uo pipefail

STATE=${KIRI_STATE:-$HOME/.kiri}
ADDR=${CONTAINERD_ADDRESS:-$STATE/run/containerd.sock}
CRI_ENDPOINT=unix://$ADDR
TOOLS=${KIRI_CTRD_TOOLS:-$HOME/.cache/kiri-containerd-tools}
HERE=$(cd "$(dirname "$0")" && pwd)
PROTO=$HERE/../../crates/kiri-api-proto/proto/cri
GRPCURL_TAG=v1.9.3
CRI_IMAGE=${CRI_IMAGE:-mirror.gcr.io/library/busybox:1.36}
N=${N:-120}
CHUNK=100

if [ -z "${GRPCURL:-}" ]; then
  GRPCURL=$TOOLS/grpcurl
  [ -x "$GRPCURL" ] || GOBIN=$TOOLS go install "github.com/fullstorydev/grpcurl/cmd/grpcurl@$GRPCURL_TAG" || { echo "cannot build grpcurl (or set GRPCURL)"; exit 2; }
fi
CTR=${CTR:-$TOOLS/ctr} CRICTL=${CRICTL:-$TOOLS/crictl}
[ -S "$ADDR" ] || { echo "no socket at $ADDR: start a Kiri daemon first"; exit 2; }

PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -8 | sed 's/^/    /'; }
crictl() { "$CRICTL" --runtime-endpoint "$CRI_ENDPOINT" --image-endpoint "$CRI_ENDPOINT" "$@"; }
g() { "$GRPCURL" -plaintext -max-msg-sz 67108864 -import-path "$PROTO" -proto api.proto -d "$2" "unix://$ADDR" "$1"; }
R=runtime.v1.RuntimeService I=runtime.v1.ImageService

# same NAME LIST LFIELD STREAM SFIELD BODY KEY [WHOLE [WANT]]: STREAM answers
# BODY with the items LIST does (by KEY; whole items too when WHOLE is 1:
# stats are sampled afresh by each call), each once, in ceil(n/100) messages
# of 1 to 100 items. WANT, if given, is the number of items expected.
same() {
  local name=$1 list=$2 lf=$3 stream=$4 sf=$5 body=$6 key=$7 whole=${8:-0} want=${9:-} u s n sizes ku ks
  u=$(g "$list" "$body" 2>&1) || { no "$name: $list" "$u"; return; }
  s=$(g "$stream" "$body" 2>&1) || { no "$name: ${stream##*/}" "$s"; return; }
  n=$(jq -s "[.[0].$lf // [] | .[]] | length" <<<"$u")
  sizes=$(jq -cs "[.[] | .$sf // [] | length]" <<<"$s")
  ku=$(jq -cs "[.[0].$lf // [] | .[] | $key] | sort" <<<"$u")
  ks=$(jq -cs "[.[] | .$sf // [] | .[] | $key] | sort" <<<"$s")
  local detail="list: $n items; stream messages: $sizes"
  if [ -n "$want" ] && [ "$n" != "$want" ]; then no "$name: $want items" "$detail"; return; fi
  if [ "$(jq length <<<"$sizes")" != $(((n + CHUNK - 1) / CHUNK)) ] || [ "$(jq "map(select(. < 1 or . > $CHUNK)) | length" <<<"$sizes")" != 0 ]; then
    no "$name: $n items in messages of 1 to $CHUNK" "$detail"; return
  fi
  if [ "$ku" != "$ks" ] || [ "$(jq 'unique | length' <<<"$ks")" != "$n" ]; then no "$name: the same $n items, each once" "$detail"; return; fi
  if [ "$whole" = 1 ] && [ "$(jq -cSs "[.[0].$lf // [] | .[]] | sort_by($key)" <<<"$u")" != "$(jq -cSs "[.[] | .$sf // [] | .[]] | sort_by($key)" <<<"$s")" ]; then
    no "$name: items equal field by field" "$detail"; return
  fi
  ok "$name: $n items in $(jq -c . <<<"$sizes")"
}

# all LABEL BODY [WANT]: the four lists that take a label selector, and the
# two that do not (images, pod metrics) unfiltered.
all() {
  local what=$1 sel=$2 want=${3:-}
  same "StreamPodSandboxes ($what)" $R/ListPodSandbox items $R/StreamPodSandboxes podSandboxes "$sel" .id 1 "$want"
  same "StreamContainers ($what)" $R/ListContainers containers $R/StreamContainers containers "$sel" .id 1 "$want"
  same "StreamContainerStats ($what)" $R/ListContainerStats stats $R/StreamContainerStats containerStats "$sel" .attributes.id 0 "$want"
  same "StreamPodSandboxStats ($what)" $R/ListPodSandboxStats stats $R/StreamPodSandboxStats podSandboxStats "$sel" .attributes.id 0 "$want"
}
others() {
  same "StreamImages ($1)" $I/ListImages images $I/StreamImages images '{}' .id 1
  same "StreamPodSandboxMetrics ($1)" $R/ListPodSandboxMetrics podMetrics $R/StreamPodSandboxMetrics podSandboxMetrics '{}' .podSandboxId 0
}

run=s$$
sel='{"filter":{"labelSelector":{"kiri-stream":"'$run'"}}}'
tmp=$(mktemp -d)
cleanup() {
  for p in $(crictl pods -q --label "kiri-stream=$run" 2>/dev/null); do crictl rmp -f "$p" >/dev/null 2>&1; done
  for i in $(seq "$N"); do crictl rmi "docker.io/library/kiri-stream-$run:$i" >/dev/null 2>&1; done
  rm -rf "$tmp"
}
trap cleanup EXIT

echo "CRI at $ADDR, $N pods and images"
# Nothing yet: no message at all, and EOF.
all "none" "$sel" 0
same "StreamImages (none)" $I/ListImages images $I/StreamImages images '{"filter":{"image":{"image":"docker.io/library/kiri-stream-'$run':none"}}}' .id 1 0
others "as found"

# N pods, each running one container.
crictl pull "$CRI_IMAGE" >/dev/null 2>&1 || no "crictl pull $CRI_IMAGE" "$(crictl pull "$CRI_IMAGE" 2>&1)"
made=0
for i in $(seq "$N"); do
  cat > "$tmp/pod.json" <<J
{"metadata":{"name":"kiri-stream-$run-$i","namespace":"kiri-stream","uid":"u-$run-$i"},"labels":{"kiri-stream":"$run"},"log_directory":"$tmp/logs/$i","linux":{}}
J
  cat > "$tmp/c.json" <<J
{"metadata":{"name":"s"},"image":{"image":"$CRI_IMAGE"},"command":["sleep","3600"],"labels":{"kiri-stream":"$run"},"log_path":"s.log","linux":{}}
J
  crictl run --no-pull "$tmp/c.json" "$tmp/pod.json" >/dev/null 2>"$tmp/err" && made=$((made + 1)) || { no "pod $i" "$(cat "$tmp/err")"; break; }
done
[ "$made" = "$N" ] && ok "$N pods, each running a container"

# N images: one shared layer, a config each (a label), in one OCI archive.
case "$(uname -m)" in arm64|aarch64) arch=arm64 ;; *) arch=amd64 ;; esac
python3 - "$tmp/images.tar" "$N" "$arch" "docker.io/library/kiri-stream-$run" <<'PY'
import hashlib, io, json, sys, tarfile
out, n, arch, name = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
blobs = {}
def blob(b):
    d = "sha256:" + hashlib.sha256(b).hexdigest(); blobs[d] = b; return {"digest": d, "size": len(b)}
def tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for p, b in files.items():
            ti = tarfile.TarInfo(p); ti.size = len(b); ti.mtime = 0; t.addfile(ti, io.BytesIO(b))
    return buf.getvalue()
layer = blob(tar({"kiri-stream": b"x\n"}))
mans = []
for i in range(1, n + 1):
    cfg = blob(json.dumps({"architecture": arch, "os": "linux", "config": {"Labels": {"kiri-stream": str(i)}}, "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}).encode())
    man = blob(json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "config": dict(cfg, mediaType="application/vnd.oci.image.config.v1+json"),
                           "layers": [dict(layer, mediaType="application/vnd.oci.image.layer.v1.tar")]}).encode())
    mans.append(dict(man, mediaType="application/vnd.oci.image.manifest.v1+json", annotations={"io.containerd.image.name": f"{name}:{i}", "org.opencontainers.image.ref.name": str(i)}))
files = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}', "index.json": json.dumps({"schemaVersion": 2, "manifests": mans}).encode()}
files.update({"blobs/sha256/" + d[7:]: b for d, b in blobs.items()})
open(out, "wb").write(tar(files))
PY
out=$("$CTR" -a "$ADDR" -n k8s.io images import --platform "linux/$arch" "$tmp/images.tar" 2>&1) || no "ctr images import ($N images)" "$out"
got=$(crictl images -q 2>/dev/null | wc -l)
[ "$got" -gt "$N" ] && ok "the CRI lists $got images" || no "the CRI lists more than $N images" "$(crictl images 2>&1 | tail -3)"

all "$N, by label" "$sel" "$N"
all "everything" '{}'
others "everything"
same "StreamContainers (running, by label)" $R/ListContainers containers $R/StreamContainers containers '{"filter":{"state":{"state":"CONTAINER_RUNNING"},"labelSelector":{"kiri-stream":"'$run'"}}}' .id 1 "$N"
pod=$(crictl pods -q --label "kiri-stream=$run" 2>/dev/null | head -1)
same "StreamPodSandboxes (one id)" $R/ListPodSandbox items $R/StreamPodSandboxes podSandboxes '{"filter":{"id":"'"$pod"'"}}' .id 1 1
same "StreamImages (one name)" $I/ListImages images $I/StreamImages images '{"filter":{"image":{"image":"docker.io/library/kiri-stream-'$run':7"}}}' .id 1 1

# UpdatePodSandboxResources: recorded on the pod in containerd's verbose info
# layout (top-level overhead/resources, each {"linux":{...}}, omitted when unset).
out=$(crictl inspectp "$pod" 2>"$tmp/err")
unset_check=$(jq -c '[.info | has("overhead"), has("resources")]' <<<"$out" 2>&1)
[ "$unset_check" = "[false,false]" ] && ok "PodSandboxStatus: unset overhead/resources omitted" || no "PodSandboxStatus: unset overhead/resources omitted" "got $unset_check"
body='{"podSandboxId":"'"$pod"'","overhead":{"cpuShares":"16","memoryLimitInBytes":"8388608"},"resources":{"cpuPeriod":"100000","cpuQuota":"50000","cpuShares":"512","memoryLimitInBytes":"268435456","cpusetCpus":"0-1","hugepageLimits":[{"pageSize":"2MB","limit":"4194304"}]}}'
out=$(g $R/UpdatePodSandboxResources "$body" 2>&1) && [ "$(jq -c . <<<"$out")" = "{}" ] && ok "UpdatePodSandboxResources: OK" || no "UpdatePodSandboxResources: OK" "$out"
out=$(crictl inspectp "$pod" 2>"$tmp/err")
r=$(jq -c '.info | [.resources.linux.cpu_period, .resources.linux.cpu_quota, .resources.linux.cpu_shares, .resources.linux.memory_limit_in_bytes, .resources.linux.cpuset_cpus, .resources.linux.hugepage_limits[0].page_size, .resources.linux.hugepage_limits[0].limit, .overhead.linux.cpu_shares, .overhead.linux.memory_limit_in_bytes]' <<<"$out" 2>&1)
[ "$r" = '[100000,50000,512,268435456,"0-1","2MB",4194304,16,8388608]' ] && ok "  recorded on the pod (crictl inspectp)" || no "  recorded on the pod (crictl inspectp)" "got $r $(cat "$tmp/err")"
out=$(g $R/UpdatePodSandboxResources '{"podSandboxId":"not-a-pod","resources":{"cpuShares":"2"}}' 2>&1)
[[ "$out" == *"Code: NotFound"* ]] && ok "UpdatePodSandboxResources: an unknown pod is NotFound" || no "UpdatePodSandboxResources: an unknown pod is NotFound" "$out"

cleanup
trap - EXIT
left=$(crictl pods -q --label "kiri-stream=$run" 2>/dev/null | wc -l)
[ "$left" = 0 ] && ok "cleaned up: no pod left" || no "cleaned up: no pod left" "$left left"
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

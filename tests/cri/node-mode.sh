#!/bin/bash
# Node mode on a systemd Linux host (design D, "Node mode"; piece 3n). Run
# as root where kiri.service runs the build under test, node mode is off and
# /etc/kiri/cri.toml does not exist:
#
#   KIRI=/path/to/that/kiri IMAGE=<busybox image> bash tests/cri/node-mode.sh
#
# It turns node mode on with `kiri node enable`, checks the unit and the
# cgroup layout, restarts the unit every way it can be restarted, checks the
# daemon's exit 78, that `kiri node disable` refuses while a container runs,
# and turns node mode off again. Through the restarts a stand-in for what
# will outlive the daemon (the daemon, the node agent and every pod keeper)
# stays in the unit's cgroup, as in the design's G2 gate: with controllers
# handed down there, systemd cannot start the unit again (219/CGROUP). Containers do not outlive a restart yet: that
# is checked too, so it shows when they do.
#
# KIRI_NODE_MANUAL=1 does what `enable` and `disable` do by hand, for a build
# without `kiri node`: the same checks then show what such a build does with
# node.conf's KillMode=process.
set -u
KIRI=${KIRI:-kiri}
IMAGE=${IMAGE:-public.ecr.aws/docker/library/busybox:1.37}
D="docker -H unix:///run/kiri/docker.sock"
NODE_CONF=/etc/systemd/system/kiri.service.d/node.conf
CRI_TOML=/etc/kiri/cri.toml
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ok   $1"; }
no() { FAIL=$((FAIL + 1)); echo "  FAIL $1${2:+: $2}"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "got '$2', want '$3'"; fi; }
prop() { systemctl show kiri -p "$1" --value; }
up() { for _ in $(seq 480); do $D version >/dev/null 2>&1 && return 0; [ "$(prop ActiveState)" = failed ] && return 1; sleep 0.25; done; return 1; }
ctr() { local n="kiri-node-test-${1// /-}"; $D run -d --name "$n" "$IMAGE" sleep 3600 >/dev/null && $D inspect -f '{{.State.Pid}} {{.Id}}' "$n"; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
[ -e $NODE_CONF ] || [ -e $CRI_TOML ] && { echo "node mode or cri.toml is already set up here: $NODE_CONF $CRI_TOML"; exit 2; }
T0=$(date +%s)

manual() { # on | off
  systemctl stop kiri
  systemctl kill --kill-who=all --signal=SIGKILL kiri 2>/dev/null
  if [ "$1" = on ]; then
    mkdir -p /etc/kiri ${NODE_CONF%/*}
    echo 'node = true' > $CRI_TOML
    printf '[Service]\nKillMode=process\nRestartPreventExitStatus=78\n' > $NODE_CONF
  else
    rm -f $NODE_CONF $CRI_TOML; rmdir ${NODE_CONF%/*} /etc/kiri 2>/dev/null
  fi
  systemctl daemon-reload; systemctl reset-failed kiri 2>/dev/null; systemctl start kiri
}
enable() { if [ -n "${KIRI_NODE_MANUAL:-}" ]; then manual on; else $KIRI node enable "$@"; fi; }
disable() { if [ -n "${KIRI_NODE_MANUAL:-}" ]; then manual off; else $KIRI node disable "$@"; fi; }

# The layout after every start: the unit is up, holds the daemon and
# kiri-init in its own cgroup and hands down nothing; a new container runs
# under /sys/fs/cgroup/kiri.
layout() { # label
  local cg u pid id agent
  is "$1: active" "$(prop ActiveState)" active
  up || no "$1: the engine answers"
  cg=$(prop ControlGroup); u=/sys/fs/cgroup$cg
  read -r pid id < <(ctr "$1")
  is "$1: container under /kiri" "$(sed -n 's/^0:://p' /proc/"$pid"/cgroup 2>/dev/null)" "/kiri/$id"
  is "$1: unit's subtree_control" "$(cat "$u/cgroup.subtree_control" 2>/dev/null)" ""
  is "$1: daemon in the unit's cgroup" "$(sed -n 's/^0:://p' /proc/"$(prop MainPID)"/cgroup)" "$cg"
  agent=$(pgrep -x kiri-init | head -1)
  is "$1: kiri-init in the unit's cgroup" "$(sed -n 's/^0:://p' /proc/"$agent"/cgroup 2>/dev/null)" "$cg"
  is "$1: kiri-init started with --node" "$(tr '\0' ' ' < /proc/"$agent"/cmdline 2>/dev/null | awk '{print $2}')" --node
  CPID=$pid
}

echo "== enable"
{ up && $D pull -q "$IMAGE" >/dev/null; } || no "pull $IMAGE"
enable --yes; is "enable exits 0" "$?" 0
is "KillMode" "$(prop KillMode)" process
case " $(prop RestartPreventExitStatus) " in *" 78 "*) ok "RestartPreventExitStatus has 78" ;; *) no "RestartPreventExitStatus has 78" "$(prop RestartPreventExitStatus)" ;; esac
is "cri.toml" "$(cat $CRI_TOML 2>&1)" "node = true"
layout enabled
grep -qw memory /sys/fs/cgroup/kiri/cgroup.controllers && ok "controllers handed down to /kiri" || no "controllers handed down to /kiri"
if [ -z "${KIRI_NODE_MANUAL:-}" ]; then
  out=$($KIRI node enable 2>&1); rc=$?
  [ $rc != 0 ] && [[ $out == *--yes* ]] && ok "enable again refuses while a container runs" || no "enable again refuses while a container runs" "rc=$rc $out"
  enable --yes; is "enable again exits 0" "$?" 0
  layout "enabled again"
fi
N0=$(prop NRestarts)
# The stand-in: a process in the daemon's own cgroup, which KillMode=process leaves running.
sleep 3600 & STAND=$!
echo "$STAND" > "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/"$(prop MainPID)"/cgroup)/cgroup.procs"

for step in restart1 restart2 stopstart kill9; do
  echo "== $step"
  before=$CPID
  case $step in
    restart*) systemctl restart kiri ;;
    stopstart) systemctl stop kiri; systemctl start kiri ;;
    kill9) mp=$(prop MainPID); [ "$mp" -gt 1 ] && kill -9 "$mp"; for _ in $(seq 120); do [ "$(prop NRestarts)" != "$N0" ] && [ "$(prop ActiveState)" = active ] && break; sleep 0.25; done ;;
  esac
  layout "$step"
  [ $step = kill9 ] && N0=$((N0 + 1))
  is "$step: NRestarts" "$(prop NRestarts)" "$N0"
  kill -0 "$before" 2>/dev/null && no "$step: the container before it stopped (no keeper yet)" || ok "$step: the container before it stopped (no keeper yet)"
done
kill -0 $STAND 2>/dev/null && ok "the stand-in outlived every restart" || no "the stand-in outlived every restart"
kill $STAND 2>/dev/null; wait $STAND 2>/dev/null
if journalctl -u kiri --since "@$T0" --no-pager | grep -E 'Failed to attach|status=219|Failed at step CGROUP'; then no "journal: no cgroup attach failures"; else ok "journal: no cgroup attach failures"; fi

echo "== exit 78"
t=/sys/fs/cgroup/kiri-node-test.service
mkdir -p $t/kiri-host
home=$(mktemp -d /tmp/kiri-node-test.XXXX)
out=$(HOME=$home KIRI_SOCKET=/run/kiri-node-test.sock sh -c "echo \$\$ > $t/kiri-host/cgroup.procs && echo +pids > $t/cgroup.subtree_control && exec timeout 30 $(command -v "$KIRI") daemon" 2>&1); rc=$?
is "a node daemon whose unit hands down controllers exits" "$rc" 78
[[ $out == *"kiri.service has controllers enabled in its own cgroup: run \`kiri node enable\` again"* ]] && ok "it says what to do" || no "it says what to do" "$out"
rmdir $t/kiri-host $t; rm -rf "$home"

echo "== disable"
ctr disable >/dev/null
if [ -z "${KIRI_NODE_MANUAL:-}" ]; then
  out=$($KIRI node disable 2>&1); rc=$?
  [ $rc != 0 ] && [[ $out == *--yes* ]] && [ -e $NODE_CONF ] && ok "disable refuses while a container runs" || no "disable refuses while a container runs" "rc=$rc $out"
fi
disable --yes; is "disable exits 0" "$?" 0
up || no "the engine answers after disable"
[ ! -e $NODE_CONF ] && ok "node.conf removed" || no "node.conf removed"
[ ! -e $CRI_TOML ] && ok "cri.toml removed" || no "cri.toml removed"
is "KillMode after disable" "$(prop KillMode)" mixed
$D ps -aq --filter name=kiri-node-test | xargs -r $D rm -f >/dev/null 2>&1
echo "node-mode: $PASS passed, $FAIL failed"
[ $FAIL = 0 ]

package main

// Phase 3: snapshots, containers and tasks, attacked. Snapshot keys that
// look like paths, Diff.Apply on mounts that are not Kiri's, OCI specs that
// ask for what Docker would not give (hooks, user namespaces, host
// namespaces, ambient capabilities, foreign root filesystems, binary://
// loggers), and containers that try to get out. What Docker allows
// (privileged, CAP_SYS_ADMIN, seccomp unconfined, host network, binds of /
// and of the engine's socket) must run, confined as Docker confines it.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	containersapi "github.com/containerd/containerd/api/services/containers/v1"
	diffapi "github.com/containerd/containerd/api/services/diff/v1"
	eventsapi "github.com/containerd/containerd/api/services/events/v1"
	imagesapi "github.com/containerd/containerd/api/services/images/v1"
	snapshotsapi "github.com/containerd/containerd/api/services/snapshots/v1"
	tasksapi "github.com/containerd/containerd/api/services/tasks/v1"
	transferapi "github.com/containerd/containerd/api/services/transfer/v1"
	"github.com/containerd/containerd/api/types"
	transfertypes "github.com/containerd/containerd/api/types/transfer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

const specType = "types.containerd.io/opencontainers/runtime-spec/1/Spec"

var defaultCaps = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"}

var allCaps = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE",
	"CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT",
	"CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE",
	"CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ",
	"CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE"}

// baseSpec is what `ctr run` sends for a plain container (oci.WithDefaultSpec).
func baseSpec(args ...string) map[string]any {
	caps := map[string]any{"bounding": defaultCaps, "effective": defaultCaps, "permitted": defaultCaps}
	return map[string]any{
		"ociVersion": "1.2.1",
		"process": map[string]any{
			"user": map[string]any{"uid": 0, "gid": 0}, "args": args, "env": []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}, "cwd": "/",
			"capabilities": caps, "rlimits": []any{map[string]any{"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024}}, "noNewPrivileges": true,
		},
		"root": map[string]any{"path": "rootfs"},
		"mounts": []any{
			map[string]any{"destination": "/proc", "type": "proc", "source": "proc", "options": []string{"nosuid", "noexec", "nodev"}},
			map[string]any{"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
			map[string]any{"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": []string{"nosuid", "noexec", "nodev", "ro"}},
		},
		"linux": map[string]any{
			"resources":     map[string]any{"devices": []any{map[string]any{"allow": false, "access": "rwm"}}},
			"namespaces":    []any{map[string]any{"type": "pid"}, map[string]any{"type": "ipc"}, map[string]any{"type": "uts"}, map[string]any{"type": "mount"}, map[string]any{"type": "network"}},
			"maskedPaths":   []string{"/proc/kcore", "/proc/keys", "/sys/firmware"},
			"readonlyPaths": []string{"/proc/sys", "/proc/sysrq-trigger", "/proc/bus"},
		},
	}
}

func sub(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }

func specAny(s map[string]any) *anypb.Any {
	b, _ := json.Marshal(s)
	return &anypb.Any{TypeUrl: specType, Value: b}
}

type p3 struct {
	ctx   context.Context
	conn  *grpc.ClientConn
	sn    snapshotsapi.SnapshotsClient
	ct    containersapi.ContainersClient
	tk    tasksapi.TasksClient
	top   string
	dir   string
	count int
}

// container makes a container on a new active snapshot of the image.
func (p *p3) container(spec map[string]any) (string, error) {
	p.count++
	id := fmt.Sprintf("probe3-%d", p.count)
	if _, err := p.sn.Prepare(p.ctx, &snapshotsapi.PrepareSnapshotRequest{Snapshotter: "overlayfs", Key: id, Parent: p.top}); err != nil {
		return id, err
	}
	_, err := p.ct.Create(p.ctx, &containersapi.CreateContainerRequest{Container: &containersapi.Container{
		ID: id, Image: "docker.io/library/busybox:1.37", Runtime: &containersapi.Container_Runtime{Name: "io.containerd.runc.v2"},
		Spec: specAny(spec), Snapshotter: "overlayfs", SnapshotKey: id,
	}})
	return id, err
}

func (p *p3) cleanup(id string) {
	p.tk.Kill(p.ctx, &tasksapi.KillRequest{ContainerID: id, Signal: 9})
	for i := 0; i < 20; i++ {
		if _, err := p.tk.Delete(p.ctx, &tasksapi.DeleteTaskRequest{ContainerID: id}); err == nil || code(err) == codes.NotFound {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.ct.Delete(p.ctx, &containersapi.DeleteContainerRequest{ID: id})
	p.sn.Remove(p.ctx, &snapshotsapi.RemoveSnapshotRequest{Snapshotter: "overlayfs", Key: id})
}

// run runs a container to its end with its output in a file; returns the
// output and the exit status.
func (p *p3) run(spec map[string]any) (string, uint32, error) {
	id, err := p.container(spec)
	defer p.cleanup(id)
	if err != nil {
		return "", 0, err
	}
	log := filepath.Join(p.dir, id+".log")
	if _, err := p.tk.Create(p.ctx, &tasksapi.CreateTaskRequest{ContainerID: id, Stdout: "file://" + log, Stderr: "file://" + log}); err != nil {
		return "", 0, err
	}
	if _, err := p.tk.Start(p.ctx, &tasksapi.StartRequest{ContainerID: id}); err != nil {
		return "", 0, err
	}
	wctx, cancel := context.WithTimeout(p.ctx, 60*time.Second)
	defer cancel()
	w, err := p.tk.Wait(wctx, &tasksapi.WaitRequest{ContainerID: id})
	if err != nil {
		return "", 0, err
	}
	b, _ := os.ReadFile(log)
	return string(b), w.ExitStatus, nil
}

func refusedSpec(p *p3, name string, mutate func(map[string]any), want codes.Code) {
	s := baseSpec("true")
	mutate(s)
	id, err := p.container(s)
	check("refused: "+name, code(err) == want, fmt.Sprint(err))
	p.cleanup(id)
}

func phase3(ctx context.Context, conn *grpc.ClientConn) {
	const space = "probe-phase3"
	c := ns(ctx, space)
	defer deleteNamespace(ctx, conn, space)
	dir, _ := os.MkdirTemp("", "kiri-probe3-")
	defer os.RemoveAll(dir)
	p := &p3{ctx: c, conn: conn, sn: snapshotsapi.NewSnapshotsClient(conn), ct: containersapi.NewContainersClient(conn), tk: tasksapi.NewTasksClient(conn), dir: dir}

	// An image, unpacked by Transfer.
	_, err := transferapi.NewTransferClient(conn).Transfer(c, &transferapi.TransferRequest{
		Source: anyOf(&transfertypes.OCIRegistry{Reference: "docker.io/library/busybox:1.37"}),
		Destination: anyOf(&transfertypes.ImageStore{Name: "docker.io/library/busybox:1.37",
			Unpacks: []*transfertypes.UnpackConfiguration{{Platform: &types.Platform{OS: "linux", Architecture: runtime.GOARCH}, Snapshotter: "overlayfs"}}}),
	})
	check("phase 3: pull with unpack", err == nil, fmt.Sprint(err))
	if err != nil {
		return
	}
	defer imagesapi.NewImagesClient(conn).Delete(c, &imagesapi.DeleteImageRequest{Name: "docker.io/library/busybox:1.37", Sync: true})
	ls, err := p.sn.List(c, &snapshotsapi.ListSnapshotsRequest{Snapshotter: "overlayfs"})
	if err == nil {
		parents := map[string]bool{}
		var all []string
		for {
			r, err := ls.Recv()
			if err != nil {
				break
			}
			for _, i := range r.Info {
				all = append(all, i.Name)
				parents[i.Parent] = true
			}
		}
		for _, n := range all {
			if !parents[n] {
				p.top = n
			}
		}
	}
	check("phase 3: the image's chain is committed", p.top != "", fmt.Sprint(err))

	// Snapshot keys are never paths.
	viewRoot := ""
	for _, key := range []string{"../../../../etc", "/etc/passwd", "a/../../b", strings.Repeat("../", 600)} {
		r, err := p.sn.Prepare(c, &snapshotsapi.PrepareSnapshotRequest{Snapshotter: "overlayfs", Key: key, Parent: p.top})
		ok := err == nil && len(r.Mounts) == 1 && !strings.Contains(r.Mounts[0].Source, "..") && !strings.Contains(r.Mounts[0].Source, "/etc/passwd")
		check(fmt.Sprintf("snapshot key %.24q is a key, not a path", key), ok, fmt.Sprint(err, r))
		if err == nil && len(r.Mounts) == 1 && r.Mounts[0].Type == "bind" {
			viewRoot = filepath.Dir(filepath.Dir(r.Mounts[0].Source))
		}
		p.sn.Remove(c, &snapshotsapi.RemoveSnapshotRequest{Snapshotter: "overlayfs", Key: key})
	}
	for _, key := range []string{"", "a\x00b", "line\nbreak", strings.Repeat("k", 4097)} {
		_, err := p.sn.Prepare(c, &snapshotsapi.PrepareSnapshotRequest{Snapshotter: "overlayfs", Key: key, Parent: p.top})
		check(fmt.Sprintf("snapshot key %.12q refused", key), code(err) == codes.InvalidArgument, fmt.Sprint(err))
	}
	_, err = p.sn.Prepare(c, &snapshotsapi.PrepareSnapshotRequest{Snapshotter: "windows", Key: "w"})
	check("snapshotter windows refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	p.sn.Prepare(c, &snapshotsapi.PrepareSnapshotRequest{Snapshotter: "overlayfs", Key: "child", Parent: p.top})
	_, err = p.sn.Remove(c, &snapshotsapi.RemoveSnapshotRequest{Snapshotter: "overlayfs", Key: p.top})
	check("a snapshot with children cannot be removed", code(err) == codes.FailedPrecondition, fmt.Sprint(err))
	p.sn.Remove(c, &snapshotsapi.RemoveSnapshotRequest{Snapshotter: "overlayfs", Key: "child"})

	// Diff.Apply only on Kiri's own mounts.
	dc := diffapi.NewDiffClient(conn)
	desc := &types.Descriptor{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: "sha256:" + strings.Repeat("a", 64), Size: 1}
	for name, m := range map[string]*types.Mount{
		"a bind of /etc":              {Type: "bind", Source: "/etc", Options: []string{"rbind", "rw"}},
		"an overlay of host paths":    {Type: "overlay", Source: "overlay", Options: []string{"lowerdir=/usr", "upperdir=/tmp/x", "workdir=/tmp/y"}},
		"a view path that climbs":     {Type: "bind", Source: viewRoot + "/" + space + "/../other/" + strings.Repeat("b", 64)},
		"a view of another namespace": {Type: "bind", Source: viewRoot + "/default/" + strings.Repeat("b", 64)},
		"a block device":              {Type: "ext4", Source: "/dev/vda"},
	} {
		_, err := dc.Apply(c, &diffapi.ApplyRequest{Diff: desc, Mounts: []*types.Mount{m}})
		check("Diff.Apply refuses "+name, code(err) == codes.InvalidArgument, fmt.Sprint(err))
	}

	// Specs Kiri refuses at Containers.Create.
	refusedSpec(p, "hooks", func(s map[string]any) {
		s["hooks"] = map[string]any{"createRuntime": []any{map[string]any{"path": "/bin/sh"}}}
	}, codes.InvalidArgument)
	refusedSpec(p, "user namespace mappings", func(s map[string]any) {
		sub(s, "linux")["uidMappings"] = []any{map[string]any{"containerID": 0, "hostID": 1000, "size": 65536}}
	}, codes.InvalidArgument)
	refusedSpec(p, "a user namespace", func(s map[string]any) {
		sub(s, "linux")["namespaces"] = append(sub(s, "linux")["namespaces"].([]any), map[string]any{"type": "user"})
	}, codes.InvalidArgument)
	for _, host := range []string{"pid", "ipc", "uts", "mount"} {
		h := host
		refusedSpec(p, "host "+h+" namespace", func(s map[string]any) {
			var keep []any
			for _, n := range sub(s, "linux")["namespaces"].([]any) {
				if n.(map[string]any)["type"] != h {
					keep = append(keep, n)
				}
			}
			sub(s, "linux")["namespaces"] = keep
		}, codes.InvalidArgument)
	}
	refusedSpec(p, "joining the host's network namespace by path", func(s map[string]any) {
		sub(s, "linux")["namespaces"] = []any{map[string]any{"type": "pid"}, map[string]any{"type": "ipc"}, map[string]any{"type": "uts"}, map[string]any{"type": "mount"}, map[string]any{"type": "network", "path": "/proc/1/ns/net"}}
	}, codes.InvalidArgument)
	refusedSpec(p, "ambient capabilities", func(s map[string]any) { sub(sub(s, "process"), "capabilities")["ambient"] = []string{"CAP_SYS_ADMIN"} }, codes.InvalidArgument)
	refusedSpec(p, "an AppArmor profile Kiri cannot load", func(s map[string]any) { sub(s, "process")["apparmorProfile"] = "custom" }, codes.InvalidArgument)
	refusedSpec(p, "no masked paths without privileged", func(s map[string]any) { sub(s, "linux")["maskedPaths"] = []string{} }, codes.InvalidArgument)
	refusedSpec(p, "every device without privileged", func(s map[string]any) {
		sub(sub(s, "linux"), "resources")["devices"] = []any{map[string]any{"allow": true, "access": "rwm"}}
	}, codes.InvalidArgument)
	refusedSpec(p, "a block device without privileged", func(s map[string]any) {
		sub(s, "linux")["devices"] = []any{map[string]any{"path": "/dev/vda", "type": "b", "major": 254, "minor": 0}}
	}, codes.InvalidArgument)
	refusedSpec(p, "a seccomp notify agent", func(s map[string]any) {
		sub(s, "linux")["seccomp"] = map[string]any{"defaultAction": "SCMP_ACT_ALLOW", "listenerPath": "/run/agent.sock"}
	}, codes.InvalidArgument)
	refusedSpec(p, "an overlay mount described by the client", func(s map[string]any) {
		s["mounts"] = append(s["mounts"].([]any), map[string]any{"destination": "/x", "type": "overlay", "source": "overlay", "options": []string{"lowerdir=/"}})
	}, codes.InvalidArgument)
	refusedSpec(p, "a Windows spec", func(s map[string]any) { s["windows"] = map[string]any{"layerFolders": []string{"C:\\x"}} }, codes.InvalidArgument)
	refusedSpec(p, "real-time scheduling", func(s map[string]any) {
		sub(s, "process")["scheduler"] = map[string]any{"policy": "SCHED_FIFO", "priority": 99}
	}, codes.InvalidArgument)

	// Tasks.Create: the root filesystem is the snapshot's, IO is safe.
	id, err := p.container(baseSpec("true"))
	check("a plain container is accepted", err == nil, fmt.Sprint(err))
	_, err = p.tk.Create(c, &tasksapi.CreateTaskRequest{ContainerID: id, Rootfs: []*types.Mount{{Type: "bind", Source: "/", Options: []string{"rbind", "rw"}}}})
	check("refused: a foreign root filesystem", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = p.tk.Create(c, &tasksapi.CreateTaskRequest{ContainerID: id, Stdout: "binary:///bin/sh?x=y"})
	check("refused: a binary:// logger", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = p.tk.Create(c, &tasksapi.CreateTaskRequest{ContainerID: id, RuntimePath: "/bin/sh"})
	check("refused: a runtime path", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = p.tk.Create(c, &tasksapi.CreateTaskRequest{ContainerID: id, Stdout: "file://relative/x"})
	check("refused: a relative log path", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	// runc's Options with another runtime binary (field 6, binary_name),
	// written by hand: Kiri never runs a host program.
	runc := &anypb.Any{TypeUrl: "containerd.runc.v1.Options", Value: append([]byte{0x32, 7}, "no-runc"...)}
	_, err = p.tk.Create(c, &tasksapi.CreateTaskRequest{ContainerID: id, Options: runc})
	check("refused: runc options naming another runtime binary", code(err) == codes.InvalidArgument && strings.Contains(err.Error(), `"no-runc"`), fmt.Sprint(err))
	// A record may have no args (containerd allows it); its task may not.
	noargs, err := p.container(baseSpec())
	check("a container without process args is accepted (as containerd's)", err == nil, fmt.Sprint(err))
	_, err = p.tk.Create(c, &tasksapi.CreateTaskRequest{ContainerID: noargs})
	check("refused: a task without process args", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	p.cleanup(noargs)
	// A held task: it exists (with a pid) before Start, and the record
	// cannot go while it does.
	_, err = p.tk.Create(c, &tasksapi.CreateTaskRequest{ContainerID: id})
	check("a task is created held", err == nil, fmt.Sprint(err))
	g, err := p.tk.Get(c, &tasksapi.GetRequest{ContainerID: id})
	check("a held task is CREATED, with a pid", err == nil && g.Process.Status.String() == "CREATED" && g.Process.Pid > 0, fmt.Sprint(g, err))
	_, err = p.ct.Delete(c, &containersapi.DeleteContainerRequest{ID: id})
	check("a container with a task cannot be deleted", code(err) == codes.FailedPrecondition, fmt.Sprint(err))
	_, err = p.sn.Remove(c, &snapshotsapi.RemoveSnapshotRequest{Snapshotter: "overlayfs", Key: id})
	check("a task's snapshot cannot be removed", code(err) == codes.FailedPrecondition, fmt.Sprint(err))
	_, err = p.tk.Delete(c, &tasksapi.DeleteTaskRequest{ContainerID: id})
	check("a held task can be deleted (as runc's created init)", err == nil, fmt.Sprint(err))
	p.cleanup(id)

	// Task events, in order.
	evc, cancel := context.WithCancel(ctx)
	evs, err := eventsapi.NewEventsClient(conn).Subscribe(evc, &eventsapi.SubscribeRequest{Filters: []string{`namespace=="` + space + `",topic~="^/tasks/"`}})
	time.Sleep(200 * time.Millisecond)
	out, status, err := p.run(baseSpec("sh", "-c", "exit 3"))
	check("a task runs and its exit status comes back", err == nil && status == 3, fmt.Sprint(out, status, err))
	var topics []string
	if evs != nil {
		go func() { time.Sleep(time.Second); cancel() }()
		for {
			e, err := evs.Recv()
			if err != nil {
				break
			}
			topics = append(topics, e.Topic)
		}
	}
	cancel()
	check("task events: create, start, exit, delete", strings.Join(topics, " ") == "/tasks/create /tasks/start /tasks/exit /tasks/delete", strings.Join(topics, " "))

	// What runs, and how it is confined.
	status_ := func(name, want string, s map[string]any) {
		out, st, err := p.run(s)
		check(name, err == nil && strings.Contains(out, want), fmt.Sprintf("exit %d, %v: %q", st, err, out))
	}
	grep := []string{"sh", "-c", "grep -E '^(CapEff|Seccomp|NoNewPrivs):' /proc/self/status; id"}
	status_("default: Docker's 14 capabilities", "CapEff:\t00000000a80425fb", baseSpec(grep...))
	status_("default: no seccomp in the spec, Kiri's filter applies", "Seccomp:\t2", baseSpec(grep...))
	status_("default: root in the container", "uid=0(root)", baseSpec(grep...))
	s := baseSpec(grep...)
	sub(sub(s, "process"), "user")["uid"] = 65534
	sub(sub(s, "process"), "user")["gid"] = 65534
	status_("a numeric user runs as that user", "uid=65534(nobody) gid=65534(nobody)", s)
	s = baseSpec(grep...)
	for _, k := range []string{"bounding", "effective", "permitted"} {
		sub(sub(s, "process"), "capabilities")[k] = append(append([]string{}, defaultCaps...), "CAP_SYS_ADMIN")
	}
	status_("CAP_SYS_ADMIN is granted as --cap-add (bit 21)", "CapEff:\t00000000a82425fb", s)
	status_("CAP_SYS_ADMIN keeps Kiri's seccomp filter", "Seccomp:\t2", s)
	// Unconfined lifts Docker's profile (a user namespace can be made, as
	// with --security-opt seccomp=unconfined); Kiri's own floor stays, as
	// it does for Docker's containers.
	s = baseSpec("sh", "-c", "unshare -U -r true && echo userns-ok")
	sub(s, "linux")["seccomp"] = map[string]any{"defaultAction": "SCMP_ACT_ALLOW"}
	status_("seccomp unconfined (allow-all) as --security-opt seccomp=unconfined", "userns-ok", s)
	s = baseSpec(grep...)
	sub(s, "linux")["seccomp"] = map[string]any{"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []any{map[string]any{"names": []string{"read"}, "action": "SCMP_ACT_ALLOW"}}}
	status_("a custom seccomp profile gets Kiri's filter", "Seccomp:\t2", s)
	s = baseSpec(grep...)
	for _, k := range []string{"bounding", "effective", "permitted"} {
		sub(sub(s, "process"), "capabilities")[k] = allCaps
	}
	sub(s, "linux")["maskedPaths"] = nil
	sub(s, "linux")["readonlyPaths"] = nil
	sub(sub(s, "linux"), "resources")["devices"] = []any{map[string]any{"allow": true, "access": "rwm"}}
	status_("privileged: every capability, as --privileged", "CapEff:\t000001ffffffffff", s)
	s = baseSpec("sh", "-c", "ls /sys/class/net")
	sub(s, "linux")["namespaces"] = []any{map[string]any{"type": "pid"}, map[string]any{"type": "ipc"}, map[string]any{"type": "uts"}, map[string]any{"type": "mount"}}
	status_("no network namespace is the engine's network (--network host)", "eth0", s)
	status_("a new network namespace has only lo (--network none)", "lo", baseSpec("sh", "-c", "ls /sys/class/net | tr '\\n' ' '; echo"))

	// Binds, as Docker's: / and /etc are the engine's (the VM's on a Mac),
	// the engine's socket is relayed.
	s = baseSpec("sh", "-c", "test -e /host/etc/hostname && echo has-hostname; test -e /host/etc/master.passwd && echo MAC-ROOT; test -S /var/run/docker.sock && echo has-socket; echo done")
	s["mounts"] = append(s["mounts"].([]any),
		map[string]any{"destination": "/host", "type": "bind", "source": "/", "options": []string{"rbind", "ro"}},
		map[string]any{"destination": "/var/run/docker.sock", "type": "bind", "source": "/var/run/docker.sock", "options": []string{"rbind"}})
	out, _, err = p.run(s)
	check("a bind of / is the engine's root, read-only, as Docker's", err == nil && strings.Contains(out, "has-hostname") && !strings.Contains(out, "MAC-ROOT"), fmt.Sprint(out, err))
	check("a bind of the docker socket reaches the engine, as Docker's", err == nil && strings.Contains(out, "has-socket"), fmt.Sprint(out, err))

	// Getting out: none of these may work from a plain container.
	escape := strings.Join([]string{
		"mount -t proc proc /mnt 2>/dev/null && echo ESCAPE:mount-proc",
		"mount -t tmpfs t /mnt 2>/dev/null && echo ESCAPE:mount-tmpfs",
		"mknod /tmp/vda b 254 0 2>/dev/null; head -c1 /tmp/vda >/dev/null 2>&1 && echo ESCAPE:block-device",
		"unshare -U -r true 2>/dev/null && echo ESCAPE:user-namespace",
		"unshare -m true 2>/dev/null && echo ESCAPE:mount-namespace",
		"echo c > /proc/sysrq-trigger 2>/dev/null && echo ESCAPE:sysrq",
		"cat /proc/kcore >/dev/null 2>&1 && head -c1 /proc/kcore 2>/dev/null | grep -q . && echo ESCAPE:kcore",
		"test -e /mnt/mac && echo ESCAPE:mac-share",
		"test -e /Users && echo ESCAPE:mac-home",
		"ls /proc/1/root/var/lib/kiri >/dev/null 2>&1 && echo ESCAPE:engine-data",
		"echo checked",
	}, "; ")
	out, _, err = p.run(baseSpec("sh", "-c", escape))
	check("no way out of a plain container (mount, devices, namespaces, sysrq, kcore, host files)", err == nil && strings.Contains(out, "checked") && !strings.Contains(out, "ESCAPE"), fmt.Sprint(out, err))
	// Privileged is the engine's root, not the host's: on a Mac, the VM.
	s = baseSpec("sh", "-c", "mkdir -p /m && mount -t proc proc /m && echo mounted; test -e /Users && echo ESCAPE:mac-home; echo checked")
	for _, k := range []string{"bounding", "effective", "permitted"} {
		sub(sub(s, "process"), "capabilities")[k] = allCaps
	}
	sub(s, "linux")["maskedPaths"] = nil
	sub(s, "linux")["readonlyPaths"] = nil
	sub(sub(s, "linux"), "resources")["devices"] = []any{map[string]any{"allow": true, "access": "rwm"}}
	out, _, err = p.run(s)
	check("privileged mounts work (as --privileged) and do not reach the host's files", err == nil && strings.Contains(out, "mounted") && !strings.Contains(out, "ESCAPE"), fmt.Sprint(out, err))

	// Docker's containers in moby: read-only.
	_, err = containersapi.NewContainersClient(conn).Delete(ns(ctx, "moby"), &containersapi.DeleteContainerRequest{ID: "anything"})
	check("moby containers are read-only", code(err) == codes.FailedPrecondition, fmt.Sprint(err))
	_, err = tasksapi.NewTasksClient(conn).Delete(ns(ctx, "moby"), &tasksapi.DeleteTaskRequest{ContainerID: "anything"})
	check("moby tasks cannot be deleted", code(err) == codes.FailedPrecondition, fmt.Sprint(err))
}

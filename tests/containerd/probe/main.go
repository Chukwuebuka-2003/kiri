// Command probe sends crafted requests straight to Kiri's CRI socket,
// with no ctr or crictl in between to tidy them up, and checks each answer:
// message size limits, namespace validation, caps on subscribers and
// connections, and Unimplemented for what is not served yet.
//
//	go run . -address ~/.kiri/run/cri.sock
//
// Prints one PASS or FAIL line per check; exits 1 if any failed.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	contentapi "github.com/containerd/containerd/api/services/content/v1"
	eventsapi "github.com/containerd/containerd/api/services/events/v1"
	nsapi "github.com/containerd/containerd/api/services/namespaces/v1"
	tasksapi "github.com/containerd/containerd/api/services/tasks/v1"
	versionapi "github.com/containerd/containerd/api/services/version/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

var (
	address = flag.String("address", os.ExpandEnv("$HOME/.kiri/run/cri.sock"), "Kiri's CRI socket")
	failed  = false
)

func check(name string, ok bool, detail string) {
	if ok {
		fmt.Printf("PASS %s\n", name)
	} else {
		failed = true
		fmt.Printf("FAIL %s: %s\n", name, detail)
	}
}

func code(err error) codes.Code { return status.Code(err) }

func dial() *grpc.ClientConn {
	c, err := grpc.NewClient("unix://"+*address,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20), grpc.MaxCallSendMsgSize(64<<20)))
	if err != nil {
		fmt.Println("FAIL dial:", err)
		os.Exit(1)
	}
	return c
}

func ns(ctx context.Context, n string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "containerd-namespace", n)
}

func main() {
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	conn := dial()
	defer conn.Close()
	nsc := nsapi.NewNamespacesClient(conn)
	ver := versionapi.NewVersionClient(conn)

	_, err := ver.Version(ctx, &emptypb.Empty{})
	check("version answers", err == nil, fmt.Sprint(err))

	// 1. Message size: 16 MiB is the limit both ways.
	big := strings.Repeat("x", 17<<20)
	_, err = nsc.Create(ctx, &nsapi.CreateNamespaceRequest{Namespace: &nsapi.Namespace{Name: "probe-big", Labels: map[string]string{"k": big}}})
	// tonic says OutOfRange where grpc-go says ResourceExhausted; it refuses
	// on the 5-byte length prefix, before reading the message.
	check("17 MiB request refused (OutOfRange or ResourceExhausted)", code(err) == codes.OutOfRange || code(err) == codes.ResourceExhausted, fmt.Sprint(err))
	under := strings.Repeat("x", 15<<20)
	_, err = nsc.Create(ctx, &nsapi.CreateNamespaceRequest{Namespace: &nsapi.Namespace{Name: "probe-big", Labels: map[string]string{"k": under}}})
	check("15 MiB request decoded, label refused (InvalidArgument)", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = ver.Version(ctx, &emptypb.Empty{})
	check("daemon still answers after oversized requests", err == nil, fmt.Sprint(err))

	// 2. Namespace names never reach a path, and bad ones are refused.
	for _, bad := range []string{"../etc", "..", "a/b", "/abs", "", "a\x00b", strings.Repeat("n", 77), "version/../../x"} {
		_, err = nsc.Create(ctx, &nsapi.CreateNamespaceRequest{Namespace: &nsapi.Namespace{Name: bad}})
		check(fmt.Sprintf("create namespace %q refused", bad), code(err) == codes.InvalidArgument, fmt.Sprint(err))
		_, err = nsc.Get(ctx, &nsapi.GetNamespaceRequest{Name: bad})
		check(fmt.Sprintf("get namespace %q refused", bad), code(err) == codes.InvalidArgument, fmt.Sprint(err))
	}
	_, err = nsc.List(ns(ctx, "../../etc"), &nsapi.ListNamespacesRequest{})
	check("namespace header ../../etc refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = nsc.Delete(ctx, &nsapi.DeleteNamespaceRequest{Name: "moby"})
	check("moby cannot be deleted (FailedPrecondition)", code(err) == codes.FailedPrecondition, fmt.Sprint(err))
	labels := map[string]string{}
	for i := 0; i < 257; i++ {
		labels[fmt.Sprintf("k%d", i)] = "v"
	}
	_, err = nsc.Create(ctx, &nsapi.CreateNamespaceRequest{Namespace: &nsapi.Namespace{Name: "probe-labels", Labels: labels}})
	check("257 labels refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))

	// 3. What is not served yet answers Unimplemented, cleanly.
	_, err = contentapi.NewContentClient(conn).Info(ns(ctx, "default"), &contentapi.InfoRequest{Digest: "sha256:" + strings.Repeat("0", 64)})
	check("Content.Info of nothing: NotFound", code(err) == codes.NotFound, fmt.Sprint(err))
	_, err = tasksapi.NewTasksClient(conn).List(ns(ctx, "default"), &tasksapi.ListTasksRequest{})
	check("Tasks.List answers (phase 3)", err == nil, fmt.Sprint(err))
	_, err = eventsapi.NewEventsClient(conn).Publish(ns(ctx, "default"), &eventsapi.PublishRequest{Topic: "/tasks/exit"})
	check("Events.Publish (forging /tasks/exit) Unimplemented", code(err) == codes.Unimplemented, fmt.Sprint(err))
	_, err = cri.NewRuntimeServiceClient(conn).RunPodSandbox(ctx, &cri.RunPodSandboxRequest{})
	check("CRI RunPodSandbox of nothing: InvalidArgument", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = cri.NewImageServiceClient(conn).PullImage(ctx, &cri.PullImageRequest{})
	check("CRI PullImage of nothing: InvalidArgument", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = cri.NewImageServiceClient(conn).PullImage(ctx, &cri.PullImageRequest{Image: &cri.ImageSpec{Image: "../../etc/passwd"}})
	check("CRI PullImage of a path: InvalidArgument", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	r, err := cri.NewImageServiceClient(conn).ImageStatus(ctx, &cri.ImageStatusRequest{Image: &cri.ImageSpec{Image: "docker.io/library/never-pulled-by-probe:1"}})
	check("CRI ImageStatus of a missing image: no error, no image", err == nil && r.Image == nil, fmt.Sprint(err))
	_, err = cri.NewImageServiceClient(conn).RemoveImage(ctx, &cri.RemoveImageRequest{Image: &cri.ImageSpec{Image: "docker.io/library/never-pulled-by-probe:1"}})
	check("CRI RemoveImage of a missing image: no error", err == nil, fmt.Sprint(err))

	// Phase 2's stores, attacked.
	phase2(ctx, conn)
	// Phase 3's snapshots, containers and tasks, attacked.
	phase3(ctx, conn)

	// 4. Bad event filters are refused before subscribing.
	ev := eventsapi.NewEventsClient(conn)
	for _, f := range []string{"topic~=(", "topic~=" + strings.Repeat("a", 2000), "topic==/tasks/exit"} {
		s, err := ev.Subscribe(ctx, &eventsapi.SubscribeRequest{Filters: []string{f}})
		if err == nil {
			_, err = s.Recv()
		}
		check(fmt.Sprintf("filter %.20q refused", f), code(err) == codes.InvalidArgument, fmt.Sprint(err))
	}

	// 5. A subscriber that never reads is cut off, not buffered.
	slowCtx, slowCancel := context.WithCancel(ctx)
	slow, err := ev.Subscribe(slowCtx, &eventsapi.SubscribeRequest{Filters: []string{`topic~="^/namespaces/"`}})
	if err != nil {
		check("slow subscriber subscribes", false, err.Error())
	} else {
		time.Sleep(200 * time.Millisecond)
		for i := 0; i < 1500; i++ {
			n := fmt.Sprintf("probe-churn-%d", i)
			nsc.Create(ctx, &nsapi.CreateNamespaceRequest{Namespace: &nsapi.Namespace{Name: n}})
			nsc.Delete(ctx, &nsapi.DeleteNamespaceRequest{Name: n})
		}
		got := 0
		for {
			_, err = slow.Recv()
			if err != nil {
				break
			}
			got++
		}
		check(fmt.Sprintf("slow subscriber cut off with ResourceExhausted after %d of 3000 events", got), code(err) == codes.ResourceExhausted && got < 3000, fmt.Sprint(err))
	}
	slowCancel()

	// 6. At most 256 subscribers. Several connections: 256 streams each at most.
	var mu sync.Mutex
	subscribed, refused := 0, 0
	var wg sync.WaitGroup
	subCtx, subCancel := context.WithCancel(ctx)
	conns := []*grpc.ClientConn{dial(), dial(), dial()}
	for i := 0; i < 300; i++ {
		wg.Add(1)
		go func(c *grpc.ClientConn) {
			defer wg.Done()
			s, err := eventsapi.NewEventsClient(c).Subscribe(subCtx, &eventsapi.SubscribeRequest{Filters: []string{`topic=="/nothing"`}})
			if err == nil {
				rctx, rcancel := context.WithTimeout(subCtx, time.Second)
				defer rcancel()
				done := make(chan error, 1)
				go func() { _, e := s.Recv(); done <- e }()
				select {
				case err = <-done:
				case <-rctx.Done():
					err = nil
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if code(err) == codes.ResourceExhausted {
				refused++
			} else if err == nil {
				subscribed++
			}
		}(conns[i%3])
	}
	wg.Wait()
	check(fmt.Sprintf("subscribers capped (%d held, %d refused)", subscribed, refused), subscribed <= 256 && refused >= 300-256, "")
	subCancel()
	for _, c := range conns {
		c.Close()
	}

	// 7. At most 512 connections per user; the rest are closed at once.
	var raw []net.Conn
	closed := 0
	for i := 0; i < 524; i++ {
		c, err := net.Dial("unix", *address)
		if err != nil {
			closed++
			continue
		}
		raw = append(raw, c)
	}
	time.Sleep(300 * time.Millisecond)
	for _, c := range raw {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		b := make([]byte, 1)
		if _, err := c.Read(b); err != nil && !os.IsTimeout(err) {
			closed++
		}
	}
	check(fmt.Sprintf("connections capped per user (%d of 524 closed)", closed), closed >= 524-512, "")
	for _, c := range raw {
		c.Close()
	}
	time.Sleep(300 * time.Millisecond)
	fresh := dial()
	_, err = versionapi.NewVersionClient(fresh).Version(ctx, &emptypb.Empty{})
	check("slots come back when connections close", err == nil, fmt.Sprint(err))
	fresh.Close()

	if failed {
		os.Exit(1)
	}
}

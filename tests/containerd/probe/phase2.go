package main

// Phase 2: the content store, images, leases and imports, attacked with
// what no ctr would send: ingest refs that try to leave the ingest
// directory, digests that lie, writes past what was declared, more writers
// than allowed, leases until they run out, and crafted archives and
// manifests (huge declared sizes, digest mismatches, a gzip bomb).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	contentapi "github.com/containerd/containerd/api/services/content/v1"
	imagesapi "github.com/containerd/containerd/api/services/images/v1"
	leasesapi "github.com/containerd/containerd/api/services/leases/v1"
	nsapi "github.com/containerd/containerd/api/services/namespaces/v1"
	streamingapi "github.com/containerd/containerd/api/services/streaming/v1"
	transferapi "github.com/containerd/containerd/api/services/transfer/v1"
	"github.com/containerd/containerd/api/types"
	transfertypes "github.com/containerd/containerd/api/types/transfer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func digestOf(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

// write sends one Content.Write session: data at offset 0, then a commit
// expecting `expected` (if not empty).
func write(ctx context.Context, cc contentapi.ContentClient, ref string, total int64, data []byte, expected string) error {
	s, err := cc.Write(ctx)
	if err != nil {
		return err
	}
	if err := s.Send(&contentapi.WriteContentRequest{Action: contentapi.WriteAction_WRITE, Ref: ref, Total: total, Data: data}); err != nil {
		return err
	}
	if _, err := s.Recv(); err != nil {
		return err
	}
	if err := s.Send(&contentapi.WriteContentRequest{Action: contentapi.WriteAction_COMMIT, Ref: ref, Total: total, Offset: int64(len(data)), Expected: expected}); err != nil {
		return err
	}
	_, err = s.Recv()
	s.CloseSend()
	return err
}

func phase2(ctx context.Context, conn *grpc.ClientConn) {
	const space = "probe-phase2"
	c := ns(ctx, space)
	cc := contentapi.NewContentClient(conn)
	ic := imagesapi.NewImagesClient(conn)
	lc := leasesapi.NewLeasesClient(conn)
	defer func() {
		// Leave nothing behind: images, ingests, leases, then the namespace.
		if l, err := ic.List(c, &imagesapi.ListImagesRequest{}); err == nil {
			for _, i := range l.Images {
				ic.Delete(c, &imagesapi.DeleteImageRequest{Name: i.Name})
			}
		}
		if s, err := cc.ListStatuses(c, &contentapi.ListStatusesRequest{}); err == nil {
			for _, st := range s.Statuses {
				cc.Abort(c, &contentapi.AbortRequest{Ref: st.Ref})
			}
		}
		if l, err := lc.List(c, &leasesapi.ListRequest{}); err == nil {
			for _, x := range l.Leases {
				lc.Delete(c, &leasesapi.DeleteRequest{ID: x.ID})
			}
		}
		ic.Delete(c, &imagesapi.DeleteImageRequest{Name: "probe/cleanup", Sync: true})
		for _, l := range []string{"probe-phase2", "probe-leases", "probe-crafted"} {
			// Records gone, so the namespaces are empty.
			deleteNamespace(ctx, conn, l)
		}
	}()

	// Ingest refs are names, not paths: one that climbs out writes nothing outside.
	escape := fmt.Sprintf("/tmp/kiri-probe-escape-%d", os.Getpid())
	ref := "../../../../../../../../.." + escape
	err := write(c, cc, ref, 5, []byte("hello"), "")
	_, statErr := os.Stat(escape)
	check("ingest ref ../../… is only a name (nothing written outside)", err == nil && os.IsNotExist(statErr), fmt.Sprint(err, statErr))
	for _, bad := range []string{"", "a\x00b", "a\nb", strings.Repeat("r", 5000)} {
		err = write(c, cc, bad, 1, []byte("x"), "")
		check(fmt.Sprintf("ingest ref %.12q refused", bad), code(err) == codes.InvalidArgument, fmt.Sprint(err))
	}

	// Digests are checked on commit and when named.
	err = write(c, cc, "probe-lie", 5, []byte("hello"), "sha256:"+strings.Repeat("0", 64))
	check("commit with a wrong expected digest refused (FailedPrecondition)", code(err) == codes.FailedPrecondition, fmt.Sprint(err))
	err = write(c, cc, "probe-lie2", 3, []byte("hello"), "")
	check("write past the declared total refused", err != nil, "accepted")
	for _, bad := range []string{"md5:abc", "sha256:../../etc/passwd", "sha256:" + strings.Repeat("z", 64), "sha256:" + strings.Repeat("a", 63)} {
		_, err = cc.Info(c, &contentapi.InfoRequest{Digest: bad})
		check(fmt.Sprintf("Content.Info %q refused (InvalidArgument)", bad), code(err) == codes.InvalidArgument, fmt.Sprint(err))
	}
	err = write(c, cc, "probe-huge", 2<<40, []byte("x"), "")
	check("a 2 TiB declared total refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = cc.Info(c, &contentapi.InfoRequest{Digest: digestOf([]byte("never written " + escape))})
	check("Content.Info of an absent blob: NotFound", code(err) == codes.NotFound, fmt.Sprint(err))

	// One writer per ref.
	s1, _ := cc.Write(c)
	s1.Send(&contentapi.WriteContentRequest{Action: contentapi.WriteAction_WRITE, Ref: "probe-locked", Total: 10, Data: []byte("a")})
	_, err = s1.Recv()
	err2 := write(c, cc, "probe-locked", 10, []byte("b"), "")
	check("a second writer on the same ref: Unavailable", err == nil && code(err2) == codes.Unavailable, fmt.Sprint(err, err2))
	s1.CloseSend()
	time.Sleep(200 * time.Millisecond)
	cc.Abort(c, &contentapi.AbortRequest{Ref: "probe-locked"})

	// At most 64 ingests in progress in a namespace.
	var streams []contentapi.Content_WriteClient
	refused := 0
	for i := 0; i < 70; i++ {
		s, err := cc.Write(c)
		if err != nil {
			refused++
			continue
		}
		s.Send(&contentapi.WriteContentRequest{Action: contentapi.WriteAction_WRITE, Ref: fmt.Sprintf("probe-many-%d", i), Total: 10, Data: []byte("a")})
		if _, err := s.Recv(); err != nil {
			if code(err) == codes.ResourceExhausted {
				refused++
			}
			continue
		}
		streams = append(streams, s)
	}
	check(fmt.Sprintf("ingests capped per namespace (%d open, %d refused of 70)", len(streams), refused), len(streams) <= 64 && refused >= 6, "")
	for _, s := range streams {
		s.CloseSend()
	}
	time.Sleep(300 * time.Millisecond)
	if st, err := cc.ListStatuses(c, &contentapi.ListStatusesRequest{}); err == nil {
		for _, x := range st.Statuses {
			cc.Abort(c, &contentapi.AbortRequest{Ref: x.Ref})
		}
	}
	st, err := cc.ListStatuses(c, &contentapi.ListStatusesRequest{})
	check("aborted ingests are gone", err == nil && len(st.Statuses) == 0, fmt.Sprint(err, st))

	// Leases: at most 1024 without an expiry in a namespace.
	lcx := ns(ctx, "probe-leases")
	made, lerr := 0, error(nil)
	for i := 0; i < 1100; i++ {
		_, lerr = lc.Create(lcx, &leasesapi.CreateRequest{ID: fmt.Sprintf("probe-%d", i)})
		if lerr != nil {
			break
		}
		made++
	}
	check(fmt.Sprintf("leases without expiry capped (%d made, then %v)", made, code(lerr)), made == 1024 && code(lerr) == codes.ResourceExhausted, fmt.Sprint(lerr))
	_, err = lc.Create(lcx, &leasesapi.CreateRequest{ID: "probe-expiring", Labels: map[string]string{"containerd.io/gc.expire": time.Now().Add(time.Hour).Format(time.RFC3339)}})
	check("a lease with an expiry still allowed past that cap", err == nil, fmt.Sprint(err))
	_, err = lc.Create(lcx, &leasesapi.CreateRequest{ID: "probe-badexp", Labels: map[string]string{"containerd.io/gc.expire": "tomorrow"}})
	check("a lease with an unreadable expiry refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = lc.AddResource(lcx, &leasesapi.AddResourceRequest{ID: "probe-expiring", Resource: &leasesapi.Resource{ID: "../../x", Type: "content"}})
	check("a lease resource that is not a digest refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = lc.AddResource(lcx, &leasesapi.AddResourceRequest{ID: "probe-expiring", Resource: &leasesapi.Resource{ID: "x", Type: "volumes"}})
	check("a lease resource of an unknown type refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	if l, err := lc.List(lcx, &leasesapi.ListRequest{}); err == nil {
		for _, x := range l.Leases {
			lc.Delete(lcx, &leasesapi.DeleteRequest{ID: x.ID})
		}
	}

	// Crafted manifests through the image store (moby: Docker's images).
	moby := ns(ctx, "moby")
	config := []byte(`{"architecture":"arm64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	write(c, cc, "probe-config", int64(len(config)), config, digestOf(config))
	huge := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:%s","size":%d}]}`, digestOf(config), len(config), strings.Repeat("1", 64), int64(1)<<52))
	write(c, cc, "probe-huge-manifest", int64(len(huge)), huge, digestOf(huge))
	_, err = ic.Create(moby, &imagesapi.CreateImageRequest{Image: &imagesapi.Image{Name: "docker.io/library/probe-huge:1", Target: &types.Descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: digestOf(huge), Size: int64(len(huge))}}})
	check("a manifest declaring a 4 PiB layer is not made a Docker image", code(err) == codes.FailedPrecondition || code(err) == codes.InvalidArgument, fmt.Sprint(err))
	var layers []string
	for i := 0; i < 5000; i++ {
		layers = append(layers, fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:%064x","size":1}`, i))
	}
	many := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[%s]}`, digestOf(config), len(config), strings.Join(layers, ",")))
	write(c, cc, "probe-many-layers", int64(len(many)), many, digestOf(many))
	_, err = ic.Create(moby, &imagesapi.CreateImageRequest{Image: &imagesapi.Image{Name: "docker.io/library/probe-many:1", Target: &types.Descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: digestOf(many), Size: int64(len(many))}}})
	check("a manifest of 5000 layers is not made a Docker image", code(err) == codes.FailedPrecondition || code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = ic.Create(c, &imagesapi.CreateImageRequest{Image: &imagesapi.Image{Name: "probe/neg:1", Target: &types.Descriptor{Digest: digestOf(huge), Size: -1}}})
	check("an image target of negative size refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = ic.Create(c, &imagesapi.CreateImageRequest{Image: &imagesapi.Image{Name: "probe/bad:1", Target: &types.Descriptor{Digest: "sha256:nothex", Size: 1}}})
	check("an image target with a bad digest refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))
	_, err = ic.Create(c, &imagesapi.CreateImageRequest{Image: &imagesapi.Image{Name: strings.Repeat("n", 5000), Target: &types.Descriptor{Digest: digestOf(huge), Size: 1}}})
	check("a 5000-byte image name refused", code(err) == codes.InvalidArgument, fmt.Sprint(err))

	// Crafted archives through Transfer's import.
	crafted := ns(ctx, "probe-crafted")
	blob := []byte("a blob")
	idx := func(digest string, size int64) []byte {
		return []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":%d,"annotations":{"io.containerd.image.name":"docker.io/library/probe-crafted:1"}}]}`, digest, size))
	}
	err = importTar(crafted, conn, tarOf(map[string][]byte{"index.json": idx(digestOf(blob), 1<<62), "blobs/sha256/" + digestOf(blob)[7:]: blob}))
	check("import: an index declaring an exabyte manifest refused", err != nil, "accepted")
	err = importTar(crafted, conn, tarOf(map[string][]byte{"index.json": idx(digestOf(blob), int64(len(blob))), "blobs/sha256/" + strings.Repeat("0", 64): blob}))
	check("import: a blob under a digest it does not have refused", err != nil, "accepted")
	err = importTar(crafted, conn, tarOf(map[string][]byte{"index.json": idx(digestOf(huge), int64(len(huge))), "blobs/sha256/" + digestOf(huge)[7:]: huge, "blobs/sha256/" + digestOf(config)[7:]: config}))
	check("import: a manifest naming a layer the archive lacks refused", err != nil, "accepted")
	err = importTar(crafted, conn, tarOf(map[string][]byte{"blobs/sha256/../../../../escape": blob, "index.json": idx(digestOf(blob), int64(len(blob)))}))
	check("import: a ../ path in the archive refused", err != nil, "accepted")

	// A gzip bomb: 1 GiB of zeros in about 1 MiB. Stored as it came; nothing
	// is decompressed on import.
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	zeros := make([]byte, 1<<20)
	for i := 0; i < 1024; i++ {
		zw.Write(zeros)
	}
	zw.Close()
	bomb := gz.Bytes()
	bombConfig := []byte(`{"architecture":"arm64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:` + fmt.Sprintf("%x", sha256.Sum256(nil)) + `"]}}`)
	bombManifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"%s","size":%d}]}`, digestOf(bombConfig), len(bombConfig), digestOf(bomb), len(bomb)))
	t0 := time.Now()
	err = importTar(crafted, conn, tarOf(map[string][]byte{
		"index.json": idx(digestOf(bombManifest), int64(len(bombManifest))),
		"blobs/sha256/" + digestOf(bombManifest)[7:]: bombManifest,
		"blobs/sha256/" + digestOf(bombConfig)[7:]:   bombConfig,
		"blobs/sha256/" + digestOf(bomb)[7:]:         bomb,
	}))
	info, ierr := cc.Info(crafted, &contentapi.InfoRequest{Digest: digestOf(bomb)})
	check(fmt.Sprintf("import: a gzip bomb (%d KiB → 1 GiB) stored compressed, not expanded (%.1fs)", len(bomb)>>10, time.Since(t0).Seconds()), err == nil && ierr == nil && info.Info.Size == int64(len(bomb)), fmt.Sprint(err, ierr))
	ic.Delete(crafted, &imagesapi.DeleteImageRequest{Name: "docker.io/library/probe-crafted:1", Sync: true})
	_, err = cc.Info(crafted, &contentapi.InfoRequest{Digest: digestOf(bomb)})
	check("the bomb's blob is collected once its image goes", code(err) == codes.NotFound, fmt.Sprint(err))
}

func tarOf(files map[string][]byte) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	// index.json last, as ctr writes it: blobs must be checked before.
	names := make([]string, 0, len(files))
	for n := range files {
		if n != "index.json" {
			names = append(names, n)
		}
	}
	if _, ok := files["index.json"]; ok {
		names = append(names, "index.json")
	}
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		tw.Write(files[n])
	}
	tw.Close()
	return b.Bytes()
}

func anyOf(m proto.Message) *anypb.Any {
	a, err := anypb.New(m)
	if err != nil {
		panic(err)
	}
	return a
}

// importTar sends `archive` through Streaming and Transfer, as ctr images
// import does, honouring the daemon's window.
func importTar(ctx context.Context, conn *grpc.ClientConn, archive []byte) error {
	sc, err := streamingapi.NewStreamingClient(conn).Stream(ctx)
	if err != nil {
		return err
	}
	id := fmt.Sprintf("probe-import-%d", time.Now().UnixNano())
	if err := sc.Send(anyOf(&streamingapi.StreamInit{ID: id})); err != nil {
		return err
	}
	if _, err := sc.Recv(); err != nil {
		return err
	}
	go func() {
		r := bytes.NewReader(archive)
		buf := make([]byte, 32<<10)
		credit := int32(0)
		for {
			for credit <= 0 {
				a, err := sc.Recv()
				if err != nil {
					return
				}
				var w transfertypes.WindowUpdate
				if a.UnmarshalTo(&w) == nil {
					credit += w.Update
				}
			}
			n, err := r.Read(buf[:min(int(credit), len(buf))])
			if n > 0 {
				if sc.Send(anyOf(&transfertypes.Data{Data: buf[:n]})) != nil {
					return
				}
				credit -= int32(n)
			}
			if err == io.EOF {
				sc.CloseSend()
				return
			}
		}
	}()
	_, err = transferapi.NewTransferClient(conn).Transfer(ctx, &transferapi.TransferRequest{
		Source:      anyOf(&transfertypes.ImageImportStream{Stream: id, MediaType: "application/x-tar"}),
		Destination: anyOf(&transfertypes.ImageStore{ExtraReferences: []*transfertypes.ImageReference{{Name: "import-probe", IsPrefix: true, AllowOverwrite: true}}}),
	})
	return err
}

func deleteNamespace(ctx context.Context, conn *grpc.ClientConn, name string) {
	nsapi.NewNamespacesClient(conn).Delete(ctx, &nsapi.DeleteNamespaceRequest{Name: name})
}

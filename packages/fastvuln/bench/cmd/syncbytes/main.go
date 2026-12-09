// Command syncbytes measures what a sync transfers (ADR-0016): a cold sync of
// a bundle, then a sync of the next bundle by a machine that holds the first.
// The stream is in memory and counts the bytes of every blob and pointer a
// consumer reads; the publisher and the consumer are the real ones
// (stream.Store.Publish, fastvuln.DB.Sync).
//
//	go run ./bench/cmd/syncbytes -dir <bundle dir> -dirty 5
//	go run ./bench/cmd/syncbytes -bundle base.tar -next after-delta.tar
//
// -next is a bundle built from the first by `fastvuln-build apply-delta`
// (-pack writes a bundle directory as the tarball that command reads); without
// it the command applies a delta of its own that adds one advisory to -dirty
// packages of every shard. -zstd publishes with an external encoder, as
// `fastvuln-build publish --zstd` does.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

func main() {
	bundlePath := flag.String("bundle", "", "the first bundle, a tarball")
	dir := flag.String("dir", "", "the first bundle, a bundle directory (a local database's db-… directory)")
	nextPath := flag.String("next", "", "the bundle after a delta tick, a tarball (default: apply a delta to -dirty packages)")
	dirty := flag.Int("dirty", 5, "without -next: packages per shard the delta adds an advisory to")
	zstdCmd := flag.String("zstd", "", `publish with this encoder instead of the built-in one, e.g. "zstd -19"`)
	pack := flag.String("pack", "", "write the first bundle to this tarball and stop (the input of apply-delta)")
	flag.Parse()

	base, err := loadBundle(*bundlePath, *dir)
	if err != nil {
		fatal(err)
	}
	if *pack != "" {
		if err := os.WriteFile(*pack, base, 0o644); err != nil {
			fatal(err)
		}
		return
	}
	var next []byte
	if *nextPath != "" {
		if next, err = os.ReadFile(*nextPath); err != nil {
			fatal(err)
		}
	} else if next, err = applyDelta(base, *dirty); err != nil {
		fatal(err)
	}

	ctx := context.Background()
	mem := &memStream{blobs: map[string][]byte{}}
	st := &stream.Store{Backend: mem}
	opts := stream.PublishOptions{}
	if *zstdCmd != "" {
		opts.Compress = external(*zstdCmd)
	}
	cache, err := os.MkdirTemp("", "syncbytes-")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(cache)
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: cache, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		fatal(err)
	}

	fmt.Println("| Sync | Files downloaded | Files reused | Downloaded | Pointer | One tar (before ADR-0016) | Time |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|")
	for _, step := range []struct {
		name   string
		bundle []byte
	}{{"cold", base}, {"after a delta", next}} {
		mem.uploaded = 0
		p, err := st.Publish(ctx, step.bundle, opts)
		if err != nil {
			fatal(err)
		}
		uploaded := mem.uploaded
		mem.blobBytes, mem.pointerBytes = 0, 0
		start := time.Now()
		res, err := db.Sync(ctx, fastvuln.SyncOptions{Store: st, MinInterval: -1})
		if err != nil {
			fatal(err)
		}
		took := time.Since(start)
		if err := db.Verify(); err != nil {
			fatal(err)
		}
		if res.Bytes != mem.blobBytes {
			fatal(fmt.Errorf("sync reports %d bytes, the stream served %d", res.Bytes, mem.blobBytes))
		}
		fmt.Printf("| %s | %d of %d | %d | %s | %s | %s | %d ms |\n", step.name, res.Files, len(p.Files), res.Reused,
			size(res.Bytes), size(mem.pointerBytes), size(int64(len(step.bundle))), took.Milliseconds())
		fmt.Fprintf(os.Stderr, "%s: downloaded %d bytes; published %d bytes in blobs (%d unpacked), uploaded %d\n", step.name, res.Bytes, stored(p), p.Size, uploaded)
		for _, f := range p.Files {
			if f.Blob != nil {
				fmt.Fprintf(os.Stderr, "  %-24s %10d -> %9d\n", f.Path, f.Size, f.Blob.Size)
			}
		}
	}
}

func stored(p *stream.Pointer) int64 {
	var n int64
	for _, f := range p.Files {
		if f.Blob != nil {
			n += f.Blob.Size
		}
	}
	return n
}

func size(n int64) string {
	switch {
	case n >= 1e6:
		return fmt.Sprintf("%.2f MB", float64(n)/1e6)
	case n >= 1000:
		return fmt.Sprintf("%.1f kB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "syncbytes:", err)
	os.Exit(1)
}

// loadBundle reads the first bundle from a tarball or from a bundle directory.
func loadBundle(tarPath, dir string) ([]byte, error) {
	if tarPath != "" {
		return os.ReadFile(tarPath)
	}
	if dir == "" {
		return nil, fmt.Errorf("set -bundle or -dir")
	}
	m, err := fst.ReadDirManifest(dir)
	if err != nil {
		return nil, err
	}
	body, err := os.ReadFile(filepath.Join(dir, fst.ManifestPath))
	if err != nil {
		return nil, err
	}
	refs := m.Files()
	files := make([]fst.File, 0, 1+len(refs))
	files = append(files, fst.File{Path: fst.ManifestPath, Data: body})
	for _, ref := range refs {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(ref.Path)))
		if err != nil {
			return nil, err
		}
		files = append(files, fst.File{Path: ref.Path, Sha256: ref.Sha256, Data: b})
	}
	var buf bytes.Buffer
	if err := fst.JoinBundle(&buf, files); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// applyDelta adds one advisory to n packages of every shard, as a delta tick
// that dirties n packages does, and moves each cursor a minute on.
func applyDelta(bundle []byte, n int) ([]byte, error) {
	m, results, err := fst.UnpackBundleForUpdate(bytes.NewReader(bundle))
	if err != nil {
		return nil, err
	}
	for i, r := range results {
		ranges, err := fst.EffectiveRanges(r)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		var pkgs []string
		for _, x := range ranges {
			if !seen[x.Pkg] {
				seen[x.Pkg] = true
				pkgs = append(pkgs, x.Pkg)
			}
		}
		sort.Strings(pkgs)
		ids := make([]string, 0, n)
		modified := make([]fst.ExtractedRange, 0, n)
		for j := 0; j < n && j < len(pkgs); j++ {
			id := fmt.Sprintf("GHSA-sync-bench-%d", j)
			ids = append(ids, id)
			modified = append(modified, fst.ExtractedRange{
				Pkg: pkgs[j*len(pkgs)/n], Fixed: "99.0.0", Kind: fst.KindFixedExclusive, Adv: id,
				Meta: &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityHigh},
			})
		}
		if results[i], err = fst.ApplyDeltaToResult(r, ids, modified, fst.DefaultCompactionThreshold); err != nil {
			return nil, err
		}
		m.SetCursor(r.Shard, m.Cursors[r.Shard].Add(time.Minute))
	}
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, results); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func external(command string) func(context.Context, []byte) ([]byte, error) {
	argv := strings.Fields(command)
	return func(ctx context.Context, data []byte) ([]byte, error) {
		cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], "--quiet", "--stdout")...)
		cmd.Stdin = bytes.NewReader(data)
		return cmd.Output()
	}
}

// memStream is a stream in memory that counts what crosses it.
type memStream struct {
	pointer      []byte
	version      int
	blobs        map[string][]byte
	uploaded     int64
	blobBytes    int64
	pointerBytes int64
}

func (m *memStream) String() string { return "mem://syncbytes" }

func (m *memStream) GetPointer(_ context.Context, ifNoneMatch string) ([]byte, string, error) {
	if m.pointer == nil {
		return nil, "", stream.ErrNoPointer
	}
	v := fmt.Sprint(m.version)
	if v == ifNoneMatch {
		return nil, "", stream.ErrNotModified
	}
	m.pointerBytes += int64(len(m.pointer))
	return m.pointer, v, nil
}

func (m *memStream) PutPointer(_ context.Context, body []byte, _ *stream.Pointer, _ string) error {
	m.pointer = body
	m.version++
	return nil
}

func (m *memStream) PutBlob(_ context.Context, sha string, b []byte) error {
	m.blobs[sha] = b
	m.uploaded += int64(len(b))
	return nil
}

func (m *memStream) HasBlob(_ context.Context, sha string) (bool, error) {
	_, ok := m.blobs[sha]
	return ok, nil
}

func (m *memStream) GetBlob(_ context.Context, sha string) (io.ReadCloser, error) {
	b, ok := m.blobs[sha]
	if !ok {
		return nil, fmt.Errorf("no blob %s", sha)
	}
	return &counted{Reader: bytes.NewReader(b), n: &m.blobBytes}, nil
}

type counted struct {
	*bytes.Reader
	n *int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	*c.n += int64(n)
	return n, err
}

func (*counted) Close() error { return nil }

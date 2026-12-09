package stream_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

// largeBundle is a one-shard npm bundle of about 1.7 MB: large enough that
// what an engine allocates to load it is dominated by the files, not by the
// maps and headers around them.
var largeBundle = sync.OnceValues(func() ([]byte, error) {
	ranges := make([]fst.ExtractedRange, 0, 60000)
	for i := range cap(ranges) {
		ranges = append(ranges, fst.ExtractedRange{
			Pkg: fmt.Sprintf("package-%06d", i), Intro: fmt.Sprintf("%d.0.0", i%97), Fixed: fmt.Sprintf("%d.0.1", i%97),
			Kind: fst.KindFixedExclusive, Adv: fmt.Sprintf("GHSA-%04d-%04d-%04d", i%9973, i%7919, i),
		})
	}
	data, err := fst.BuildShardFromRanges("npm", ranges)
	if err != nil {
		return nil, err
	}
	m := &fst.Manifest{Shards: []string{"npm"}, BuiltAt: t0}
	m.SetCursor("npm", t0)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
})

// loadAllocs publishes the large bundle and returns how many bytes an engine
// allocates to load it from the stream; how many decoding its blobs costs by
// itself (the same download, into io.Discard); and the size of its files.
func loadAllocs(tb testing.TB) (allocated, decoding, files int64) {
	tb.Helper()
	ctx := context.Background()
	b, err := largeBundle()
	if err != nil {
		tb.Fatal(err)
	}
	st, _ := newStore()
	p, err := st.Publish(ctx, b, stream.PublishOptions{})
	if err != nil {
		tb.Fatal(err)
	}
	var m0, m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	r, err := st.Reader(p)
	if err != nil {
		tb.Fatal(err)
	}
	for _, f := range p.Files {
		if err := r.File(ctx, f.Path, io.Discard); err != nil {
			tb.Fatal(err)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	e, err := fst.Open(ctx, fst.Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, &stream.Source{Store: st})
	if err != nil {
		tb.Fatal(err)
	}
	runtime.ReadMemStats(&m2)
	_ = e.Close()
	return int64(m2.TotalAlloc - m1.TotalAlloc), int64(m1.TotalAlloc - m0.TotalAlloc), p.Size
}

// An engine in memory loads a bundle from the files it downloads. Holding
// them, then a tar joined from them, then the files read back out of the tar
// cost three copies of the bundle, each grown by doubling. Beyond what
// decoding the blobs costs, a load allocates the files once: 1.05x here, and
// about 2x under the race detector, which makes sync.Pool drop at random.
// With the tar it was 10x.
func TestSourceLoadsWithoutATar(t *testing.T) {
	allocated, decoding, files := loadAllocs(t)
	beyond := float64(allocated-decoding) / float64(files)
	t.Logf("allocated %d bytes to load %d bytes of files, %d of them decoding: %.2fx the files beyond decoding",
		allocated, files, decoding, beyond)
	if beyond > 3 {
		t.Fatalf("a load allocates %.2fx the bundle beyond decoding it, want the files once (at most 3x)", beyond)
	}
}

func BenchmarkSourceLoad(b *testing.B) {
	var allocated, decoding, files int64
	for b.Loop() {
		a, d, f := loadAllocs(b)
		allocated += a
		decoding += d
		files = f
	}
	b.ReportMetric(float64(allocated)/float64(b.N), "alloc-bytes/load")
	b.ReportMetric(float64(allocated-decoding)/float64(b.N)/float64(files), "x-bundle-beyond-decoding")
}

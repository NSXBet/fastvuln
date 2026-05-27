package static_test

import (
	"context"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/NSXBet/fastvuln/internal/pkg/source"
	"github.com/NSXBet/fastvuln/internal/pkg/static"
)

func TestStaticSource_Shards(t *testing.T) {
	s := &static.Source{Root: "../../../testdata/osv-fixtures"}
	got, err := s.Shards(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"npm": true, "PyPI": true, "Go": true}
	for _, sh := range got {
		if !want[sh] {
			t.Fatalf("unexpected shard %q in %v", sh, got)
		}
		delete(want, sh)
	}
	if len(want) != 0 {
		t.Fatalf("missing shards: %v", want)
	}
}

func TestStaticSource_Fetch_AllShards(t *testing.T) {
	s := &static.Source{Root: "../../../testdata/osv-fixtures"}
	got := map[string]map[string]struct{}{}
	err := s.Fetch(context.Background(), []string{"npm", "PyPI", "Go"}, func(e source.Entry) error {
		if got[e.Shard] == nil {
			got[e.Shard] = make(map[string]struct{})
		}
		got[e.Shard][e.Key] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ shard, key string }{
		{"npm", "lodash"},
		{"npm", "minimist"},
		{"npm", "multi-pkg"},
		{"PyPI", "multi-pkg"},
		{"Go", "example.com/go-vuln-pkg-1"},
		{"PyPI", "pypi-vuln-pkg-1"},
	} {
		if _, ok := got[want.shard][want.key]; !ok {
			t.Fatalf("missing %s/%s; got=%v", want.shard, want.key, got[want.shard])
		}
	}
}

// TestStaticSource_PartialShardSelection asserts that requesting only "npm"
// never touches the PyPI or Go directories.
func TestStaticSource_PartialShardSelection(t *testing.T) {
	inner := fstest.MapFS{
		"npm/a.json":  {Data: []byte(`{"affected":[{"package":{"ecosystem":"npm","name":"a"}}]}`)},
		"npm/b.json":  {Data: []byte(`{"affected":[{"package":{"ecosystem":"npm","name":"b"}}]}`)},
		"PyPI/c.json": {Data: []byte(`{"affected":[{"package":{"ecosystem":"PyPI","name":"c"}}]}`)},
		"Go/d.json":   {Data: []byte(`{"affected":[{"package":{"ecosystem":"Go","name":"d"}}]}`)},
	}
	cf := newCountingFS(inner)
	s := &static.Source{FS: cf}

	var emitted []string
	err := s.Fetch(context.Background(), []string{"npm"}, func(e source.Entry) error {
		emitted = append(emitted, e.Shard+"/"+e.Key)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(emitted) != 2 {
		t.Fatalf("expected 2 npm emissions, got %v", emitted)
	}
	for _, path := range cf.snapshot() {
		if strings.HasPrefix(path, "PyPI") || strings.HasPrefix(path, "Go") {
			t.Fatalf("opened path under unrequested shard: %q (all=%v)", path, cf.snapshot())
		}
	}
}

// TestStaticSource_RejectsBadJSON ensures parse errors surface, not skip silently.
func TestStaticSource_RejectsBadJSON(t *testing.T) {
	inner := fstest.MapFS{
		"npm/a.json": {Data: []byte(`{not json}`)},
	}
	s := &static.Source{FS: inner}
	err := s.Fetch(context.Background(), []string{"npm"}, func(source.Entry) error { return nil })
	if err == nil {
		t.Fatalf("expected parse error, got nil")
	}
}

type countingFS struct {
	inner fs.FS
	mu    sync.Mutex
	paths []string
}

func newCountingFS(inner fs.FS) *countingFS { return &countingFS{inner: inner} }

func (c *countingFS) record(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paths = append(c.paths, path)
}

func (c *countingFS) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.paths))
	copy(out, c.paths)
	return out
}

func (c *countingFS) Open(name string) (fs.File, error) {
	c.record(name)
	return c.inner.Open(name)
}

func (c *countingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	c.record(name)
	return fs.ReadDir(c.inner, name)
}

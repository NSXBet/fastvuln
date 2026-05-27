package fastvuln_test

import (
	"context"
	"errors"
	"testing"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/filter"
)

func TestBuild_FromFixtures(t *testing.T) {
	src := &fastvuln.StaticSource{Root: "testdata/osv-fixtures"}
	f, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{
		FalsePositiveRate: 0.001,
	}, src)
	if err != nil {
		t.Fatal(err)
	}
	// Known vulnerable packages.
	for _, p := range []struct{ shard, key string }{
		{"npm", "lodash"},
		{"npm", "minimist"},
		{"PyPI", "pypi-vuln-pkg-1"},
		{"Go", "example.com/go-vuln-pkg-1"},
	} {
		got, err := f.MayContain(p.shard, p.key)
		if err != nil || !got {
			t.Fatalf("%s/%s: got=%v err=%v", p.shard, p.key, got, err)
		}
	}
	if f.Stats().SourceDigest == "" {
		t.Fatalf("source digest not set")
	}
}

func TestBuild_PartialShardSelection(t *testing.T) {
	src := &fastvuln.StaticSource{Root: "testdata/osv-fixtures"}
	f, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{
		Shards:            []string{"npm"},
		FalsePositiveRate: 0.001,
	}, src)
	if err != nil {
		t.Fatal(err)
	}

	if !f.HasShard("npm") {
		t.Fatalf("npm shard missing")
	}
	if f.HasShard("PyPI") {
		t.Fatalf("PyPI shard unexpectedly loaded; shards=%v", f.Shards())
	}
	_, err = f.MayContain("PyPI", "pypi-vuln-pkg-1")
	if !errors.Is(err, filter.ErrShardNotLoaded) {
		t.Fatalf("expected ErrShardNotLoaded, got %v", err)
	}
}

func TestBuild_UnknownShardRejected(t *testing.T) {
	src := &fastvuln.StaticSource{Root: "testdata/osv-fixtures"}
	_, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{
		Shards: []string{"NotAnEcosystem"},
	}, src)
	if err == nil {
		t.Fatalf("expected error for unadvertised shard")
	}
}

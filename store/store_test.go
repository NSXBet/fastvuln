package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/NSXBet/fastvuln/filter"
	"github.com/NSXBet/fastvuln/store"
)

func mkFilter(t *testing.T) *filter.Filter {
	t.Helper()
	b := filter.NewBuilder(filter.BuilderConfig{FalsePositiveRate: 0.001})
	b.Add("npm", "lodash")
	b.Add("npm", "minimist")
	b.AddShard("npm")
	return b.Build()
}

func TestLocalFile_RoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snap.bin")
	s := store.LocalFile{Path: path}
	if err := s.Save(context.Background(), mkFilter(t)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	hit, _ := got.MayContain("npm", "lodash")
	if !hit {
		t.Fatalf("round-tripped filter lost membership")
	}
}

func TestLocalFile_NoSnapshot(t *testing.T) {
	s := store.LocalFile{Path: filepath.Join(t.TempDir(), "missing.bin")}
	_, err := s.Load(context.Background())
	if !errors.Is(err, store.ErrNoSnapshot) {
		t.Fatalf("want ErrNoSnapshot, got %v", err)
	}
}

func TestLocalFile_AtomicSave(t *testing.T) {
	// Verify Save writes via temp + rename: after Save, no .tmp file remains.
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.bin")
	s := store.LocalFile{Path: path}
	if err := s.Save(context.Background(), mkFilter(t)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == "snap.bin.tmp" {
			t.Fatalf("temp file leaked: %s", e.Name())
		}
	}
}

func TestMemory_RoundTrip(t *testing.T) {
	var m store.Memory
	if _, err := m.Load(context.Background()); !errors.Is(err, store.ErrNoSnapshot) {
		t.Fatalf("want ErrNoSnapshot on empty store, got %v", err)
	}
	if err := m.Save(context.Background(), mkFilter(t)); err != nil {
		t.Fatal(err)
	}
	if len(m.Bytes()) == 0 {
		t.Fatalf("Memory.Bytes empty after Save")
	}
	got, err := m.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	hit, _ := got.MayContain("npm", "minimist")
	if !hit {
		t.Fatalf("round-trip lost membership")
	}
}

func TestEncodeDecode(t *testing.T) {
	body, err := store.Encode(mkFilter(t))
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	hit, _ := g.MayContain("npm", "lodash")
	if !hit {
		t.Fatalf("encode/decode lost membership")
	}
}

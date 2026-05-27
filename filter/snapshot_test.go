package filter_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/filter"
)

func mkFilter(t *testing.T) *filter.Filter {
	t.Helper()
	b := filter.NewBuilder(filter.BuilderConfig{
		FalsePositiveRate: 0.001,
		SourceDigest:      "sha256:test",
	})
	for i := 0; i < 200; i++ {
		b.Add("npm", fmt.Sprintf("pkg-%d", i))
	}
	for i := 0; i < 50; i++ {
		b.Add("PyPI", fmt.Sprintf("py-%d", i))
	}
	b.SetProvenance("npm", filter.ShardProvenance{Generation: 1234, Cursor: "2026-05-27T00:00:00Z"})
	return b.Build()
}

func TestSnapshotRoundTrip(t *testing.T) {
	f := mkFilter(t)
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	g, err := filter.ReadFrom(&buf)
	if err != nil {
		t.Fatal(err)
	}
	// Every entry survives.
	for i := 0; i < 200; i++ {
		got, err := g.MayContain("npm", fmt.Sprintf("pkg-%d", i))
		if err != nil || !got {
			t.Fatalf("pkg-%d: got=%v err=%v", i, got, err)
		}
	}
	if g.Stats().SourceDigest != "sha256:test" {
		t.Fatalf("digest lost: %q", g.Stats().SourceDigest)
	}
	if g.Stats().Provenance["npm"].Generation != 1234 {
		t.Fatalf("provenance lost: %+v", g.Stats().Provenance)
	}
	if g.Stats().TotalBytes == 0 {
		t.Fatalf("TotalBytes zero after read")
	}
	if time.Since(g.Stats().BuiltAt) > time.Hour {
		t.Fatalf("BuiltAt unreasonable: %v", g.Stats().BuiltAt)
	}
}

func TestSnapshotBadMagic(t *testing.T) {
	bad := append([]byte("XXXX"), make([]byte, 100)...)
	_, err := filter.ReadFrom(bytes.NewReader(bad))
	if !errors.Is(err, filter.ErrBadMagic) {
		t.Fatalf("want ErrBadMagic, got %v", err)
	}
}

func TestSnapshotTruncated(t *testing.T) {
	f := mkFilter(t)
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	// Cut the last 16 bytes.
	all := buf.Bytes()
	_, err := filter.ReadFrom(bytes.NewReader(all[:len(all)-16]))
	if err == nil {
		t.Fatalf("expected error on truncated snapshot")
	}
}

func TestSnapshotCRCMismatch(t *testing.T) {
	f := mkFilter(t)
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	all := buf.Bytes()
	// Flip a byte well past the header / meta — somewhere in the shard payload.
	pos := len(all) - 100
	all[pos] ^= 0xFF
	_, err := filter.ReadFrom(bytes.NewReader(all))
	if !errors.Is(err, filter.ErrCRCMismatch) {
		t.Fatalf("want ErrCRCMismatch, got %v", err)
	}
}

func TestSnapshotUnsupportedVersion(t *testing.T) {
	f := mkFilter(t)
	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	all := buf.Bytes()
	all[4] = 99 // bump version
	_, err := filter.ReadFrom(bytes.NewReader(all))
	if !errors.Is(err, filter.ErrUnsupportedVer) {
		t.Fatalf("want ErrUnsupportedVer, got %v", err)
	}
}

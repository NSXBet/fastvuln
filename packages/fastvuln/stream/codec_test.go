package stream

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
)

var updateFixtures = flag.Bool("update", false, "rewrite testdata with the zstd command on PATH")

// referenceInput is what testdata/reference-19.zst holds.
func referenceInput() []byte {
	var b bytes.Buffer
	for i := range 3000 {
		fmt.Fprintf(&b, "GHSA-%04x-%04x pkg-%d introduced %d.%d.0 fixed %d.%d.1\n", i*7919%251, i*104729%127, i%97, i%13, i%7, i%13, i%7+1)
	}
	return b.Bytes()
}

// A publisher may compress with the reference encoder at a high level
// (fastvuln-build publish --zstd "zstd -19"): its frames must read with the
// decoder consumers ship. The fixture is such a frame, checked in so the test
// does not depend on a zstd binary; -update rewrites it.
func TestDecompressReadsTheReferenceEncoder(t *testing.T) {
	const fixture = "testdata/reference-19.zst"
	want := referenceInput()
	if *updateFixtures {
		cmd := exec.Command("zstd", "-19", "--quiet", "--stdout")
		cmd.Stdin = bytes.NewReader(want)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fixture, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	frame, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := decompress(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	got, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("decoded %d bytes, want %d: %v", len(got), len(want), err)
	}
	// And the built-in encoder, for the comparison the ADR makes.
	own, err := compress(want)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d bytes: reference encoder at 19 %d, built-in %d", len(want), len(frame), len(own))
}

func TestCompressIsDeterministic(t *testing.T) {
	in := referenceInput()
	a, err := compress(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := compress(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("the same file compressed to two different blobs")
	}
}

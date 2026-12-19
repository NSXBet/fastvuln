package fst

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Compaction carries AdvisoryCount forward from the previous base, so it stops
// matching the rebuilt advisories.dict once a delta adds advisories. Sizing the
// dict by that field on unpack dropped the identity of every new advisory.
func TestBundleRoundTripKeepsAdvisoryIDsAfterCompaction(t *testing.T) {
	base, err := BuildShardFromRanges("npm", []ExtractedRange{
		{Pkg: "a", Intro: "1.0.0", Fixed: "2.0.0", Adv: "ADV-A"},
	})
	if err != nil {
		t.Fatal(err)
	}
	base.meta.AdvisoryCount = 1
	compacted, err := compact(base, map[string][]ExtractedRange{
		"b": {{Pkg: "b", Intro: "1.0.0", Fixed: "2.0.0", Adv: "ADV-B"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := PackBundle(&buf, &Manifest{Shards: []string{"npm"}, Cursor: time.Now()}, map[string]*shardData{"npm": compacted}); err != nil {
		t.Fatal(err)
	}
	_, shards, err := UnpackBundle(&buf)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for i := 0; i < shards["npm"].meta.AdvisoryDictSize; i++ {
		got[shards["npm"].advDict.Lookup(i)] = ""
	}
	for _, want := range []string{"ADV-A", "ADV-B"} {
		if _, ok := got[want]; !ok {
			t.Errorf("advisory %s missing from unpacked dictionary (have %v)", want, got)
		}
	}
}

func TestDecodeFrontCodedBinaryRejectsWrongSize(t *testing.T) {
	body, anchors := buildFrontCodedDict([]string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, 8)
	bin := encodeFrontCodedBinary(body, anchors)
	if _, err := decodeFrontCodedBinary(bin, 9, 8); err != nil {
		t.Fatalf("correct size rejected: %v", err)
	}
	if _, err := decodeFrontCodedBinary(bin, 1, 8); err == nil {
		t.Fatal("dictionary of 9 entries accepted as 1")
	}
}

func writeBundle(t *testing.T, dir, shard string, data *shardData, cursor time.Time) string {
	t.Helper()
	m := &Manifest{Shards: []string{shard}, BuiltAt: time.Now()}
	m.SetCursor(shard, cursor)
	var buf bytes.Buffer
	if err := PackBundle(&buf, m, map[string]*shardData{shard: data}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bundle.tar")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// Every shard file is checksummed and required: corrupting or dropping any of
// them must fail the unpack, not load a shard that answers differently.
func TestUnpackRejectsCorruptOrMissingShardFiles(t *testing.T) {
	data := mustBuild(t, "npm", []ExtractedRange{{Pkg: "p", Intro: "1.0.0", Fixed: "2.0.0", Adv: "A"}})
	data = mustApply(t, data, []string{"B"}, []ExtractedRange{{Pkg: "q", Intro: "1.0.0", Fixed: "2.0.0", Adv: "B"}}, 1000)
	var buf bytes.Buffer
	if err := PackBundle(&buf, &Manifest{Shards: []string{"npm"}}, map[string]*shardData{"npm": data}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := UnpackBundle(bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("intact bundle rejected: %v", err)
	}
	for _, file := range []string{"fst.bin", "ranges.bin", "versions.dict", "advisories.dict", "secondary.bin"} {
		for _, mode := range []string{"corrupt", "drop"} {
			t.Run(file+"/"+mode, func(t *testing.T) {
				out := rewriteTar(t, buf.Bytes(), "npm/"+file, mode)
				if _, _, err := UnpackBundle(bytes.NewReader(out)); err == nil {
					t.Fatalf("%s %s: unpack succeeded", mode, file)
				}
			})
		}
	}
}

func rewriteTar(t *testing.T, in []byte, target, mode string) []byte {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(in))
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		body, _ := io.ReadAll(tr)
		if hdr.Name == target {
			if mode == "drop" {
				continue
			}
			body = append([]byte(nil), body...)
			body[len(body)-1] ^= 0xFF
		}
		hdr.Size = int64(len(body))
		_ = tw.WriteHeader(hdr)
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	return out.Bytes()
}

// A bundle of an older format is ErrOlderFormat, and says "older format",
// which the build-full workflow matches on to publish over it after a bump.
func TestParseManifestOlderFormat(t *testing.T) {
	_, err := ParseManifest([]byte(fmt.Sprintf(`{"format_version": %d}`, BundleFormatVersion-1)))
	if !errors.Is(err, ErrOlderFormat) || !strings.Contains(err.Error(), "older format") {
		t.Errorf("older format: %v", err)
	}
	_, err = ParseManifest([]byte(fmt.Sprintf(`{"format_version": %d}`, BundleFormatVersion+1)))
	if !errors.Is(err, ErrNewerFormat) || errors.Is(err, ErrOlderFormat) || !strings.Contains(err.Error(), "update fastvuln") {
		t.Errorf("newer format: %v", err)
	}
}

// A bundle dir on disk reports its format the way a bundle does.
func TestReadDirManifestFormat(t *testing.T) {
	for _, c := range []struct {
		version int
		want    error
	}{{BundleFormatVersion - 1, ErrOlderFormat}, {BundleFormatVersion + 1, ErrNewerFormat}} {
		dir := t.TempDir()
		body := fmt.Sprintf(`{"format_version": %d}`, c.version)
		if err := os.WriteFile(filepath.Join(dir, ManifestPath), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDirManifest(dir); !errors.Is(err, c.want) {
			t.Errorf("format %d: %v, want %v", c.version, err, c.want)
		}
	}
}

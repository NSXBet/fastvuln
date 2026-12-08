package fst

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func packDirTestBundle(t *testing.T) []byte {
	t.Helper()
	mal := &AdvisoryMeta{Kind: KindMalware, Severity: SeverityCritical, Aliases: []string{"GHSA-m"}}
	npm := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "evil", Intro: "1.0.0", Fixed: "1.0.0", Kind: KindPoint, Adv: "MAL-1", Meta: mal},
		{Pkg: "lodash", Intro: "", Fixed: "4.17.21", Kind: KindFixedExclusive, Adv: "GHSA-l"},
	})
	// A delta layer, so secondary.bin is non-empty in one shard.
	npm = mustApply(t, npm, []string{"GHSA-n"}, []ExtractedRange{
		{Pkg: "newpkg", Intro: "", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "GHSA-n"},
	}, 1<<30)
	pypi := mustBuild(t, "PyPI", []ExtractedRange{
		{Pkg: "django", Intro: "", Fixed: "4.2.1", Kind: KindFixedExclusive, Adv: "PYSEC-1"},
	})
	m := &Manifest{BuiltAt: time.Unix(1_800_000_000, 0).UTC(), Source: "osv", Shards: []string{"npm", "PyPI"}}
	m.SetCursor("npm", m.BuiltAt)
	m.SetCursor("PyPI", m.BuiltAt)
	var buf bytes.Buffer
	if err := PackBundle(&buf, m, map[string]*shardData{"npm": npm, "PyPI": pypi}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// buildEngineFromBundle opens bundle the in-memory way (Open over a file).
func buildEngineFromBundle(t *testing.T, bundle []byte) *Engine {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bundle.tar")
	if err := os.WriteFile(p, bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	e, err := Open(context.Background(), Config{Shards: []string{"npm", "PyPI"}, RefreshInterval: time.Hour}, &FileBundleSource{Path: p})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func TestBundleDirRoundTrip(t *testing.T) {
	bundle := packDirTestBundle(t)
	dir := filepath.Join(t.TempDir(), "db")
	m, err := WriteBundleDir(bytes.NewReader(bundle), dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Source != "osv" || len(m.Shards) != 2 {
		t.Fatalf("manifest %+v", m)
	}
	if err := VerifyDir(dir); err != nil {
		t.Fatal(err)
	}

	e, err := OpenDir(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mem := buildEngineFromBundle(t, bundle)
	for _, q := range []struct{ shard, pkg, ver string }{
		{"npm", "evil", "1.0.0"}, {"npm", "evil", "1.0.1"}, {"npm", "lodash", "4.17.20"},
		{"npm", "newpkg", "1.0.0"}, {"npm", "absent", "1.0.0"}, {"PyPI", "Django", "4.2.0"},
		{"PyPI", "django", "4.2.1"}, {"Go", "x", "v1.0.0"},
	} {
		v1, m1 := e.Lookup(q.shard, q.pkg, q.ver)
		v2, m2 := mem.Lookup(q.shard, q.pkg, q.ver)
		if v1 != v2 || !reflect.DeepEqual(m1, m2) {
			t.Errorf("%v: dir %v %+v, memory %v %+v", q, v1, m1, v2, m2)
		}
	}
	if v, ms := e.Lookup("npm", "evil", "1.0.0"); v != VerdictVulnerable || len(ms) != 1 || ms[0].Kind != KindMalware {
		t.Fatalf("evil@1.0.0 = %v %+v", v, ms)
	}
	info, ok := e.Snapshot()
	if !ok || !info.BuiltAt.Equal(m.BuiltAt) {
		t.Fatalf("snapshot %+v %v", info, ok)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if e.Check("npm", "evil", "1.0.0") != VerdictUnknown {
		t.Fatal("closed engine still answers")
	}

	// One shard only.
	e, err = OpenDir(dir, []string{"PyPI"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Shards(); len(got) != 1 || got[0] != "PyPI" {
		t.Fatalf("shards %v", got)
	}
	_ = e.Close()
	if _, err := OpenDir(dir, []string{"Maven"}, nil); err == nil {
		t.Fatal("opened a shard the bundle does not have")
	}

	// The directory must not exist: a half-written one must never pass as a
	// complete database.
	if _, err := WriteBundleDir(bytes.NewReader(bundle), dir); err == nil {
		t.Fatal("overwrote an existing directory")
	}
}

func TestBundleDirDetectsDamage(t *testing.T) {
	bundle := packDirTestBundle(t)
	for _, tc := range []struct {
		name   string
		damage func(path string) error
		open   bool // OpenDir still succeeds (same size); VerifyDir must catch it
	}{
		{"truncated", func(p string) error { return os.Truncate(p, 3) }, false},
		{"flipped byte", func(p string) error {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			b[len(b)-1] ^= 0xff
			return os.WriteFile(p, b, 0o644)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "db")
			if _, err := WriteBundleDir(bytes.NewReader(bundle), dir); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "npm", "ranges.bin")
			if err := tc.damage(p); err != nil {
				t.Fatal(err)
			}
			if err := VerifyDir(dir); err == nil {
				t.Fatal("VerifyDir accepted a damaged file")
			}
			e, err := OpenDir(dir, nil, nil)
			if tc.open != (err == nil) {
				t.Fatalf("OpenDir err = %v, want success %v", err, tc.open)
			}
			if e != nil {
				_ = e.Close()
			}
		})
	}
}

func TestWriteBundleDirRefusesBadBundle(t *testing.T) {
	bundle := packDirTestBundle(t)
	dir := filepath.Join(t.TempDir(), "db")
	if _, err := WriteBundleDir(bytes.NewReader(bundle[:len(bundle)/2]), dir); err == nil {
		t.Fatal("wrote a truncated bundle")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("left %s behind: %v", dir, err)
	}
}

// A manifest whose shard name is a path must not write outside the
// directory: the bundle comes from a stream the caller may not control.
func TestWriteBundleDirRefusesPathShardNames(t *testing.T) {
	sd := mustBuild(t, "npm", []ExtractedRange{{Pkg: "a", Fixed: "1.0.0", Kind: KindFixedExclusive, Adv: "GHSA-a"}})
	for _, name := range []string{"../escape", "a/../../escape", `..\escape`} {
		m := &Manifest{BuiltAt: time.Unix(1_800_000_000, 0).UTC(), Source: "osv", Shards: []string{name}}
		m.SetCursor(name, m.BuiltAt)
		var buf bytes.Buffer
		if err := PackBundle(&buf, m, map[string]*shardData{name: sd}); err != nil {
			t.Fatal(err)
		}
		root := t.TempDir()
		_, err := WriteBundleDir(bytes.NewReader(buf.Bytes()), filepath.Join(root, "db"))
		if err == nil || !strings.Contains(err.Error(), "invalid shard name") {
			t.Errorf("shard %q: err %v, want an invalid shard name", name, err)
		}
		if _, err := os.Stat(filepath.Join(root, "escape")); err == nil {
			t.Errorf("shard %q: wrote outside the bundle directory", name)
		}
	}
}

func TestCheckShardNames(t *testing.T) {
	for _, shards := range [][]string{{"npm", "npm"}, {"npm\x00"}, {"C:x"}, {"NUL"}, {"com1.txt"}, {"npm."}, {".npm"}, {"a\\b"}} {
		m := Manifest{FormatVersion: BundleFormatVersion, Shards: shards}
		if err := m.checkShardNames(); err == nil {
			t.Fatalf("shards %q accepted", shards)
		}
	}
	ok := Manifest{FormatVersion: BundleFormatVersion, Shards: []string{"npm", "PyPI", "crates.io", "Rocky Linux", "GitHub_Actions", "Debian-12"}}
	if err := ok.checkShardNames(); err != nil {
		t.Fatal(err)
	}
}

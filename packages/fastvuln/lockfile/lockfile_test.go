package lockfile_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

func TestExtract(t *testing.T) {
	res, err := lockfile.Extract(context.Background(), "testdata/tree")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"py/requirements.txt", "tool/bun.lock", "web/package-lock.json"}; !reflect.DeepEqual(res.Lockfiles, want) {
		t.Fatalf("lockfiles %v, want %v (node_modules must be skipped)", res.Lockfiles, want)
	}
	got := res.Queries()
	want := []fastvuln.Query{
		{Ecosystem: "PyPI", Name: "django", Version: "4.2.0"},
		{Ecosystem: "npm", Name: "evil", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
	}
	// Name normalization is the extractor's: compare case-insensitively.
	if len(got) != len(want) {
		t.Fatalf("queries %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Ecosystem != want[i].Ecosystem || !strings.EqualFold(got[i].Name, want[i].Name) || got[i].Version != want[i].Version {
			t.Fatalf("query %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != fastvuln.SkipNotPinned || res.Skipped[0].String() != "py/requirements.txt: flask>=2.0 (not pinned)" {
		t.Fatalf("skipped %v, want the unpinned flask requirement", res.Skipped)
	}
	lodash := fastvuln.Query{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}
	if where := res.Where(lodash); !reflect.DeepEqual(where, []string{"tool/bun.lock", "web/package-lock.json"}) {
		t.Fatalf("lodash pinned in %v", where)
	}
}

func TestExtractCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lockfile.Extract(ctx, "testdata/tree"); err == nil {
		t.Fatal("canceled context: no error")
	}
}

// A malformed lockfile does not stop the scan: it is listed as unreadable
// and the rest of the tree is still read.
func TestExtractKeepsGoing(t *testing.T) {
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("testdata/tree")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "broken"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "broken", "package-lock.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := lockfile.Extract(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Queries()) != 4 {
		t.Fatalf("queries %+v: the good lockfiles were not read", res.Queries())
	}
	var bad []fastvuln.Skip
	for _, s := range res.Skipped {
		if s.Reason == fastvuln.SkipUnreadable {
			bad = append(bad, s)
		}
	}
	if len(bad) != 1 || bad[0].Source != "broken/package-lock.json" || bad[0].Detail == "" {
		t.Fatalf("unreadable %+v", bad)
	}
}

// A lockfile path scans that file alone.
func TestExtractOneFile(t *testing.T) {
	res, err := lockfile.Extract(context.Background(), "testdata/tree/web/package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Lockfiles, []string{"package-lock.json"}) || len(res.Queries()) == 0 {
		t.Fatalf("lockfiles %v queries %v", res.Lockfiles, res.Queries())
	}
	if _, err := lockfile.Extract(context.Background(), "testdata/nope"); err == nil {
		t.Fatal("missing root: no error")
	}
}

func TestExtractComposer(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "composer.lock")
	if err := os.WriteFile(lock, []byte(`{
		"packages": [{"name": "symfony/http-kernel", "version": "v5.4.19"}],
		"packages-dev": [{"name": "phpunit/phpunit", "version": "dev-main"}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := lockfile.Extract(context.Background(), lock)
	if err != nil {
		t.Fatal(err)
	}
	want := []fastvuln.Query{
		{Ecosystem: "Packagist", Name: "phpunit/phpunit", Version: "dev-main"},
		{Ecosystem: "Packagist", Name: "symfony/http-kernel", Version: "v5.4.19"},
	}
	if got := res.Queries(); !reflect.DeepEqual(got, want) || len(res.Skipped) != 0 {
		t.Fatalf("queries %+v skipped %v, want %+v", got, res.Skipped, want)
	}
}

func TestExtractComposerNull(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "composer.lock")
	if err := os.WriteFile(lock, []byte("null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := lockfile.Extract(context.Background(), lock)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != fastvuln.SkipUnreadable {
		t.Fatalf("skipped %+v, want one unreadable lockfile", res.Skipped)
	}
}

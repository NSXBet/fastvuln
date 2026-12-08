package lockfile_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/NSXBet/fastvuln"
	"github.com/NSXBet/fastvuln/lockfile"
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
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != "not pinned" || res.Skipped[0].String() != "py/requirements.txt: flask>=2.0 (not pinned)" {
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

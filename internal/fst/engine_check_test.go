package fst

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestCheckVerdicts(t *testing.T) {
	e := makeTestEngine(t, "npm", []ExtractedRange{
		{Pkg: "ok", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "A"},
		{Pkg: "bad-bound", Intro: "1.0.0", Fixed: "not-a-version", Kind: KindFixedExclusive, Adv: "B"},
		{Pkg: "bad-bound", Intro: "5.0.0", Fixed: "6.0.0", Kind: KindFixedExclusive, Adv: "C"},
		{Pkg: "bad-point", Intro: "garbage", Fixed: "garbage", Kind: KindPoint, Adv: "D"},
	})
	cases := []struct {
		shard, pkg, ver string
		want            Verdict
	}{
		{"npm", "ok", "1.5.0", VerdictVulnerable},
		{"npm", "ok", "2.0.0", VerdictNotVulnerable},
		{"npm", "unknown-pkg", "1.0.0", VerdictNotVulnerable},
		{"npm", "ok", "not-a-version", VerdictUnknown},   // query doesn't parse
		{"PyPI", "ok", "1.5.0", VerdictUnknown},          // shard not loaded
		{"npm", "bad-bound", "5.5.0", VerdictVulnerable}, // a covering range wins
		{"npm", "bad-bound", "3.0.0", VerdictUnknown},    // the unparseable range might cover it
		{"npm", "bad-point", "1.0.0", VerdictNotVulnerable},
	}
	for _, c := range cases {
		if got := e.Check(c.shard, c.pkg, c.ver); got != c.want {
			t.Errorf("Check(%s, %s, %s) = %v, want %v", c.shard, c.pkg, c.ver, got, c.want)
		}
		if got, want := e.IsKnownVulnerable(c.shard, c.pkg, c.ver), c.want == VerdictVulnerable; got != want {
			t.Errorf("IsKnownVulnerable(%s, %s, %s) = %v, want %v", c.shard, c.pkg, c.ver, got, want)
		}
	}
}

func TestCheckWithoutSnapshotIsUnknown(t *testing.T) {
	var e Engine
	if got := e.Check("npm", "lodash", "4.17.20"); got != VerdictUnknown {
		t.Errorf("Check on an engine with no snapshot = %v, want unknown", got)
	}
	if _, ok := e.Snapshot(); ok {
		t.Error("Snapshot reported ok with nothing loaded")
	}
}

func TestSnapshotReportsCursors(t *testing.T) {
	cursor := time.Date(2026, 5, 27, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := writeBundle(t, dir, "npm", mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "p", Intro: "1.0.0", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "A"},
	}), cursor)
	e, err := Open(t.Context(), Config{Shards: []string{"npm"}, RefreshInterval: time.Hour}, &FileBundleSource{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	info, ok := e.Snapshot()
	if !ok || !info.Cursors["npm"].Equal(cursor) || info.LoadedAt.IsZero() {
		t.Errorf("Snapshot = %+v, ok=%v; want npm cursor %v and a load time", info, ok, cursor)
	}
}

// The lazy version cache is filled by concurrent lookups; run under -race.
func TestCheckConcurrentLookupsFillCacheSafely(t *testing.T) {
	var rs []ExtractedRange
	for i := 0; i < 200; i++ {
		v := fmt.Sprintf("1.%d", i)
		rs = append(rs, ExtractedRange{Pkg: "p", Intro: v, Fixed: v, Kind: KindPoint, Adv: "A"})
	}
	e := makeTestEngine(t, "PyPI", rs)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if e.Check("PyPI", "p", fmt.Sprintf("1.%d", i)) != VerdictVulnerable {
					t.Errorf("p@1.%d not vulnerable", i)
					return
				}
			}
		}()
	}
	wg.Wait()
}

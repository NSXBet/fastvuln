package fst

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func parseRecord(t *testing.T, js string) *OSVRecord {
	t.Helper()
	var r OSVRecord
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestExtractSkipsWithdrawnAdvisory(t *testing.T) {
	r := parseRecord(t, `{"id":"W","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"foo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}],"versions":["1.0.0"]}]}`)
	if got := ExtractRangesFromRecord("npm", r); len(got) != 0 {
		t.Errorf("withdrawn advisory produced %d ranges: %+v", len(got), got)
	}
}

func TestExtractSkipsGitRanges(t *testing.T) {
	r := parseRecord(t, `{"id":"G","affected":[{"package":{"ecosystem":"npm","name":"foo"},"ranges":[
		{"type":"GIT","repo":"https://github.com/x/y","events":[{"introduced":"0"},{"fixed":"6f2b1c0d9e8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"}]},
		{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"}]}]}]}`)
	got := ExtractRangesFromRecord("npm", r)
	if len(got) != 1 || got[0].Intro != "1.0.0" || got[0].Fixed != "1.2.0" {
		t.Errorf("want only the SEMVER range, got %+v", got)
	}
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBuildFromZipCountsAndIndexesOnlyLiveAdvisories(t *testing.T) {
	res, err := BuildShardFromZip("npm", zipOf(t, map[string]string{
		"A.json": `{"id":"A","affected":[{"package":{"ecosystem":"npm","name":"foo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`,
		"W.json": `{"id":"W","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"bar"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if res.Data.meta.AdvisoryCount != 1 {
		t.Errorf("AdvisoryCount = %d, want 1 (withdrawn excluded)", res.Data.meta.AdvisoryCount)
	}
	e := buildEngineFromShardData(t, "npm", res.Data)
	if !e.IsKnownVulnerable("npm", "foo", "1.0.0") {
		t.Error("foo@1.0.0 should be vulnerable")
	}
	if e.IsKnownVulnerable("npm", "bar", "1.0.0") {
		t.Error("bar@1.0.0 flagged by a withdrawn advisory")
	}
}

func TestBuildFromZipRejectsUnparseableRecord(t *testing.T) {
	_, err := BuildShardFromZip("npm", zipOf(t, map[string]string{"X.json": `{"id":`}))
	if err == nil || !strings.Contains(err.Error(), "X.json") {
		t.Fatalf("want a parse error naming X.json, got %v", err)
	}
}

// Before these ecosystems had a comparator every lookup answered "not
// vulnerable": the shard was built, loaded and silently useless.
func TestEngineMatchesNonSemverEcosystems(t *testing.T) {
	cases := []struct{ shard, pkg, intro, fixed, in, out string }{
		{"PyPI", "django", "0", "4.2.1", "4.2rc1", "4.2.1"},
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.0-beta9", "2.15.0", "2.14.1", "2.15.0"},
		{"NuGet", "Newtonsoft.Json", "0", "13.0.1", "12.0.3", "13.0.1"},
	}
	for _, c := range cases {
		r := parseRecord(t, `{"id":"X","affected":[{"package":{"ecosystem":"`+c.shard+`","name":"`+c.pkg+`"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"`+c.intro+`"},{"fixed":"`+c.fixed+`"}]}]}]}`)
		e := buildEngineFromShardData(t, c.shard, mustBuild(t, c.shard, ExtractRangesFromRecord(c.shard, r)))
		if !e.IsKnownVulnerable(c.shard, c.pkg, c.in) {
			t.Errorf("%s %s@%s inside [%s,%s) reported clean", c.shard, c.pkg, c.in, c.intro, c.fixed)
		}
		if e.IsKnownVulnerable(c.shard, c.pkg, c.out) {
			t.Errorf("%s %s@%s (fixed) reported vulnerable", c.shard, c.pkg, c.out)
		}
	}
}

// OSV's "0" means "since the beginning" only as an interval's introduced
// event. As an enumerated version it is a real release — malware is often
// published as version 0 — and was dropped, so pkg@0 read as clean (found by
// validate on the real PyPI dump).
func TestEnumeratedVersionZeroIsIndexed(t *testing.T) {
	r := parseRecord(t, `{"id":"MAL-1","affected":[{"package":{"ecosystem":"PyPI","name":"evil"},"versions":["0"]}]}`)
	ranges := ExtractRangesFromRecord("PyPI", r)
	for name, e := range map[string]*Engine{
		"base":      buildEngineFromShardData(t, "PyPI", mustBuild(t, "PyPI", ranges)),
		"secondary": buildEngineFromShardData(t, "PyPI", mustApply(t, mustBuild(t, "PyPI", nil), []string{"MAL-1"}, ranges, 1000)),
	} {
		if got := e.Check("PyPI", "evil", "0"); got != VerdictVulnerable {
			t.Errorf("%s: evil@0 = %v, want vulnerable", name, got)
		}
		if got := e.Check("PyPI", "evil", "1.0"); got != VerdictNotVulnerable {
			t.Errorf("%s: evil@1.0 = %v, want not vulnerable", name, got)
		}
	}
}

// An interval's "0" introduced bound stays unbounded even when "0" is also in
// the version dictionary because some package enumerates it.
func TestIntervalZeroStaysUnboundedNextToEnumeratedZero(t *testing.T) {
	e := buildEngineFromShardData(t, "PyPI", mustBuild(t, "PyPI", []ExtractedRange{
		{Pkg: "evil", Intro: "0", Fixed: "0", Kind: KindPoint, Adv: "MAL-1"},
		{Pkg: "lib", Intro: "0", Fixed: "2.0", Kind: KindFixedExclusive, Adv: "A"},
	}))
	if got := e.Check("PyPI", "lib", "0a1"); got != VerdictVulnerable {
		t.Errorf("lib@0a1 = %v, want vulnerable (below every version, inside [0, 2.0))", got)
	}
}

// OSV evaluates a range's events sorted by version. Each case is a real
// record shape; "in"/"out" are versions OSV's API reports affected / not.
func TestExtractEvaluatesEventsInVersionOrder(t *testing.T) {
	cases := []struct {
		name, shard, events string
		in, out             []string
	}{
		{"listed out of order (npm grunt-radical)", "npm",
			`[{"introduced":"0.0.14"},{"fixed":"0.0.13"}]`, []string{"0.0.14", "1.0.0"}, []string{"0.0.12", "0.0.13"}},
		{"pairs listed newest first (MAL ng2-file-upload)", "npm",
			`[{"introduced":"8.0.1"},{"last_affected":"8.0.3"},{"introduced":"7.0.2"},{"last_affected":"7.0.3"}]`,
			[]string{"7.0.2", "7.0.3", "8.0.1", "8.0.3"}, []string{"7.0.4", "8.0.0", "8.0.4"}},
		{"introduced while already affected is a no-op", "npm",
			`[{"introduced":"1.0.0"},{"introduced":"2.0.0"},{"fixed":"3.0.0"}]`, []string{"1.5.0", "2.5.0"}, []string{"0.5.0", "3.0.0"}},
		{"fixed with nothing introduced is ignored", "npm",
			`[{"fixed":"1.0.0"},{"introduced":"2.0.0"},{"fixed":"3.0.0"}]`, []string{"2.5.0"}, []string{"0.5.0", "1.5.0"}},
		{"chained last_affected (PyPI avif) — as api.osv.dev answers", "PyPI",
			`[{"introduced":"0"},{"last_affected":"0.8.0"},{"last_affected":"0.8.1"}]`, []string{"0.1", "0.8.0", "0.8.1"}, []string{"0.8.0.1", "0.8.0.post1", "0.8.2", "1.0"}},
		{"limit closes the range like fixed", "npm",
			`[{"introduced":"1.0.0"},{"limit":"2.0.0"}]`, []string{"1.0.0", "1.9.9"}, []string{"0.9.0", "2.0.0", "3.0.0"}},
		{"ties at one version: fixed beats introduced", "npm",
			`[{"introduced":"1.0.0"},{"fixed":"1.0.0"}]`, nil, []string{"0.9.0", "1.0.0", "1.5.0"}},
		{"ties at one version: last_affected beats introduced", "npm",
			`[{"introduced":"1.0.0"},{"last_affected":"1.0.0"}]`, []string{"1.0.0"}, []string{"0.9.0", "1.0.1"}},
		{"re-introduced after a fix", "npm",
			`[{"introduced":"1.0.0"},{"fixed":"1.2.0"},{"introduced":"2.0.0"},{"fixed":"2.1.0"}]`, []string{"1.1.0", "2.0.5"}, []string{"1.2.0", "1.9.0", "2.1.0"}},
		{"a second fixed does not extend the interval (spec, and OSV)", "npm",
			`[{"introduced":"0"},{"fixed":"1.0.0"},{"fixed":"2.0.0"}]`, []string{"0.5.0"}, []string{"1.0.0", "1.5.0"}},
		{"PyPI post-release fixed below introduced (dydx-v4-client)", "PyPI",
			`[{"introduced":"1.1.5.post1"},{"fixed":"1.1.5"}]`, []string{"1.1.5.post1", "1.2"}, []string{"1.1.4", "1.1.5"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := parseRecord(t, `{"id":"X","affected":[{"package":{"ecosystem":"`+c.shard+`","name":"p"},"ranges":[{"type":"ECOSYSTEM","events":`+c.events+`}]}]}`)
			e := buildEngineFromShardData(t, c.shard, mustBuild(t, c.shard, ExtractRangesFromRecord(c.shard, r)))
			for _, v := range c.in {
				if got := e.Check(c.shard, "p", v); got != VerdictVulnerable {
					t.Errorf("p@%s = %v, want vulnerable", v, got)
				}
			}
			for _, v := range c.out {
				if got := e.Check(c.shard, "p", v); got != VerdictNotVulnerable {
					t.Errorf("p@%s = %v, want not vulnerable", v, got)
				}
			}
		})
	}
}

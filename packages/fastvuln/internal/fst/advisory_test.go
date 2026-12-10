package fst

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestCVSS3BaseScore(t *testing.T) {
	for _, tc := range []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", 5.4},
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
	} {
		got, ok := cvss3BaseScore(tc.vector)
		if !ok || got != tc.want {
			t.Errorf("%s = %v, %v; want %v", tc.vector, got, ok, tc.want)
		}
	}
	for _, bad := range []string{"", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N"} {
		if _, ok := cvss3BaseScore(bad); ok {
			t.Errorf("%q scored", bad)
		}
	}
}

func record(t *testing.T, js string) *OSVRecord {
	t.Helper()
	var r OSVRecord
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestMetaFromRecord(t *testing.T) {
	for _, tc := range []struct {
		name, js string
		want     AdvisoryMeta
	}{
		{"malware by id", `{"id":"MAL-2025-1","aliases":["GHSA-x"]}`,
			AdvisoryMeta{Kind: KindMalware, Aliases: []string{"GHSA-x"}}},
		{"malware by alias", `{"id":"GHSA-y","aliases":["MAL-2025-2","CVE-1"]}`,
			AdvisoryMeta{Kind: KindMalware, Aliases: []string{"CVE-1", "MAL-2025-2"}}},
		{"GHSA label", `{"id":"GHSA-z","database_specific":{"severity":"MODERATE"}}`,
			AdvisoryMeta{Kind: KindVuln, Severity: SeverityMedium}},
		{"CVSS beats a lower label", `{"id":"GHSA-w","database_specific":{"severity":"LOW"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`,
			AdvisoryMeta{Kind: KindVuln, Severity: SeverityCritical}},
		{"label beats a lower CVSS", `{"id":"GHSA-v","database_specific":{"severity":"HIGH"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"}]}`,
			AdvisoryMeta{Kind: KindVuln, Severity: SeverityHigh}},
		{"CVSS v4 alone is unknown", `{"id":"X","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}]}`,
			AdvisoryMeta{Kind: KindVuln}},
		{"odd database_specific is ignored", `{"id":"PYSEC-1","database_specific":["not","an","object"]}`,
			AdvisoryMeta{Kind: KindVuln}},
		{"non-string severity label is ignored", `{"id":"RUSTSEC-1","database_specific":{"severity":7}}`,
			AdvisoryMeta{Kind: KindVuln}},
	} {
		if got := MetaFromRecord(record(t, tc.js)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestMetaTableRoundTrip(t *testing.T) {
	ids := []string{"A", "B", "C"}
	metas := map[string]AdvisoryMeta{
		"A": {Kind: KindMalware},
		"B": {Kind: KindVuln, Severity: SeverityHigh, Aliases: []string{"CVE-2026-1", "GHSA-q"}},
		"C": {},
	}
	b := encodeMetaTable(ids, func(id string) AdvisoryMeta { return metas[id] })
	tbl, err := decodeMetaTable(b, len(ids))
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		got, ok := tbl.get(i)
		if !ok || !reflect.DeepEqual(got, metas[id]) {
			t.Errorf("%s: got %+v %v, want %+v", id, got, ok, metas[id])
		}
	}
	if _, ok := tbl.get(3); ok {
		t.Error("out-of-range record read")
	}
	if _, err := decodeMetaTable(b, 4); err == nil {
		t.Error("table accepted for a dictionary of another size")
	}
	if _, err := decodeMetaTable(b[:len(b)-1], 3); err == nil {
		t.Error("truncated table accepted")
	}
}

// Lookup reports every covering advisory with its metadata, through every
// path a shard takes: fresh build, pack/unpack, the delta layer, compaction.
func TestLookupReportsEveryMatch(t *testing.T) {
	mal := &AdvisoryMeta{Kind: KindMalware, Aliases: []string{"GHSA-m"}}
	high := &AdvisoryMeta{Kind: KindVuln, Severity: SeverityHigh, Aliases: []string{"CVE-2026-9"}}
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "evil", Intro: "1.0.0", Fixed: "1.0.0", Kind: KindPoint, Adv: "MAL-1", Meta: mal},
		{Pkg: "evil", Intro: "", Fixed: "2.0.0", Kind: KindFixedExclusive, Adv: "GHSA-h", Meta: high},
		// A second range of the same advisory covering the same version.
		{Pkg: "evil", Intro: "0.5.0", Fixed: "1.5.0", Kind: KindFixedExclusive, Adv: "GHSA-h", Meta: high},
		{Pkg: "other", Intro: "", Fixed: "3.0.0", Kind: KindFixedExclusive, Adv: "GHSA-o"},
	})
	want := []Match{
		{ID: "GHSA-h", Kind: KindVuln, Severity: SeverityHigh, Aliases: []string{"CVE-2026-9"}},
		{ID: "MAL-1", Kind: KindMalware, Aliases: []string{"GHSA-m"}},
	}
	check := func(t *testing.T, e *Engine, want []Match) {
		t.Helper()
		v, got := e.Lookup("npm", "evil", "1.0.0")
		if v != VerdictVulnerable || !sameMatches(got, want) {
			t.Fatalf("Lookup(evil@1.0.0) = %v %+v, want %+v", v, got, want)
		}
		if v, got := e.Lookup("npm", "evil", "2.0.0"); v != VerdictNotVulnerable || got != nil {
			t.Fatalf("Lookup(evil@2.0.0) = %v %+v", v, got)
		}
		if v, got := e.Lookup("npm", "other", "1.0.0"); v != VerdictVulnerable || len(got) != 1 || got[0].ID != "GHSA-o" || got[0].Kind != KindVuln {
			t.Fatalf("Lookup(other@1.0.0) = %v %+v", v, got)
		}
		if e.Check("npm", "evil", "1.0.0") != VerdictVulnerable {
			t.Fatal("Check disagrees with Lookup")
		}
	}
	t.Run("base", func(t *testing.T) { check(t, buildEngineFromShardData(t, "npm", base), want) })

	// A delta adds a new malware advisory to the same package.
	mal2 := &AdvisoryMeta{Kind: KindMalware}
	for name, threshold := range thresholds {
		t.Run(name, func(t *testing.T) {
			d := mustApply(t, base, []string{"MAL-2"}, []ExtractedRange{
				{Pkg: "evil", Intro: "1.0.0", Fixed: "1.0.0", Kind: KindPoint, Adv: "MAL-2", Meta: mal2},
			}, threshold)
			check(t, buildEngineFromShardData(t, "npm", d), append(append([]Match(nil), want...), Match{ID: "MAL-2", Kind: KindMalware}))
		})
	}
}

func sameMatches(got, want []Match) bool {
	if len(got) != len(want) {
		return false
	}
	byID := map[string]Match{}
	for _, m := range got {
		byID[m.ID] = m
	}
	for _, w := range want {
		if g, ok := byID[w.ID]; !ok || !reflect.DeepEqual(g, w) {
			return false
		}
	}
	return true
}

// Metadata must survive compaction exactly: it is rebuilt from the base, so a
// lossy round trip would silently turn malware into a plain vulnerability.
func TestCompactionKeepsMetadata(t *testing.T) {
	meta := &AdvisoryMeta{Kind: KindMalware, Severity: SeverityCritical, Aliases: []string{"CVE-1", "GHSA-1"}}
	base := mustBuild(t, "npm", []ExtractedRange{
		{Pkg: "a", Intro: "1.0.0", Fixed: "1.0.0", Kind: KindPoint, Adv: "MAL-9", Meta: meta},
	})
	// Touch an unrelated package and force a compaction.
	d := mustApply(t, base, []string{"GHSA-u"}, []ExtractedRange{
		{Pkg: "b", Intro: "", Fixed: "1.0.0", Kind: KindFixedExclusive, Adv: "GHSA-u"},
	}, 1)
	_, got := buildEngineFromShardData(t, "npm", d).Lookup("npm", "a", "1.0.0")
	if len(got) != 1 || !reflect.DeepEqual(got[0], Match{ID: "MAL-9", Kind: KindMalware, Severity: SeverityCritical, Aliases: meta.Aliases}) {
		t.Fatalf("after compaction: %+v", got)
	}
}

// Check and Lookup walk rows separately (Check's walk is the hot path); they
// must agree on every verdict, through the base and the delta layer, with
// unevaluable bounds mixed in.
func TestLookupAgreesWithCheck(t *testing.T) {
	seed := int64(0x5eed)
	next := func(n int) int {
		seed = seed * 16807 % 2147483647
		return int(seed % int64(n))
	}
	ver := func() string { return fmt.Sprintf("%d.%d.0", next(4), next(4)) }
	var base, delta []ExtractedRange
	for i := 0; i < 400; i++ {
		r := ExtractedRange{Pkg: fmt.Sprintf("p%d", next(30)), Adv: fmt.Sprintf("A%d", next(60))}
		switch next(4) {
		case 0:
			v := ver()
			r.Intro, r.Fixed, r.Kind = v, v, KindPoint
		case 1:
			r.Intro, r.Fixed, r.Kind = ver(), ver(), KindFixedExclusive
		case 2:
			r.Intro, r.Fixed, r.Kind = "", ver(), KindLastAffected
		default:
			r.Intro, r.Fixed, r.Kind = "not-a-version", ver(), KindFixedExclusive
		}
		if i%5 == 0 {
			delta = append(delta, r)
		} else {
			base = append(base, r)
		}
	}
	data := mustBuild(t, "npm", base)
	ids := map[string]bool{}
	for _, r := range delta {
		ids[r.Adv] = true
	}
	touched := make([]string, 0, len(ids))
	for id := range ids {
		touched = append(touched, id)
	}
	for name, d := range map[string]*shardData{"base": data, "secondary": mustApply(t, data, touched, delta, 1<<30)} {
		e := buildEngineFromShardData(t, "npm", d)
		for p := 0; p < 30; p++ {
			for a := 0; a < 5; a++ {
				for b := 0; b < 5; b++ {
					pkg, v := fmt.Sprintf("p%d", p), fmt.Sprintf("%d.%d.0", a, b)
					got, matches := e.Lookup("npm", pkg, v)
					if want := e.Check("npm", pkg, v); got != want || (got == VerdictVulnerable) != (len(matches) > 0) {
						t.Fatalf("%s %s@%s: Lookup %v (%d matches), Check %v", name, pkg, v, got, len(matches), want)
					}
				}
			}
		}
	}
}

func TestLookupRetainsUncertaintyWithMatches(t *testing.T) {
	known := ExtractedRange{Pkg: "pkg", Adv: "A", Intro: "1.0.0", Fixed: "1.0.0", Kind: KindPoint}
	unknown := ExtractedRange{Pkg: "pkg", Adv: "B", Intro: "invalid", Fixed: "2.0.0", Kind: KindFixedExclusive}
	base := mustBuild(t, "npm", []ExtractedRange{known, unknown})
	secondary := mustApply(t, base, []string{"B"}, []ExtractedRange{unknown}, 1<<30)
	for name, data := range map[string]*shardData{"base": base, "secondary": secondary} {
		e := buildEngineFromShardData(t, "npm", data)
		v, matches, uncertain := e.LookupWithUncertainty("npm", "pkg", "1.0.0")
		if v != VerdictVulnerable || !uncertain || len(matches) != 1 || matches[0].ID != "A" {
			t.Fatalf("%s: verdict %s, matches %v, uncertain %v", name, v, matches, uncertain)
		}
	}
}

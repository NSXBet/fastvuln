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

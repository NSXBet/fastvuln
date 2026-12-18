package fastvuln_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource/datasourcetest"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

const (
	aikidoNPM     = "/malware_predictions.json"
	aikidoPyPI    = "/malware_pypi.json"
	aikidoNPMBody = `[
		{"package_name":"evil","version":"1.0.0","reason":"MALWARE"},
		{"package_name":"feed-only","version":"1.2.3","reason":"MALWARE"},
		{"package_name":"ignored","version":"*","reason":"TELEMETRY"},
		{"package_name":"ignored","version":"*","reason":"PROTESTWARE"},
		{"package_name":"ignored","version":"*","reason":"UNKNOWN"}
	]`
	aikidoPyPIBody = `[{"package_name":"Feed_Py","version":"*","reason":"MALWARE"}]`
)

type aikidoFixture struct {
	mu   sync.Mutex
	body map[string]string
	etag map[string]string
	seen map[string][]string
	fail string
	a    fastvuln.Aikido
}

func serveAikido(t testing.TB, npm, pypi string) *aikidoFixture {
	t.Helper()
	f := &aikidoFixture{
		body: map[string]string{aikidoNPM: npm, aikidoPyPI: pypi},
		etag: map[string]string{aikidoNPM: `"npm1"`, aikidoPyPI: `"py1"`},
		seen: make(map[string][]string),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		tag, ok := f.etag[r.URL.Path]
		if !ok || r.URL.Path == f.fail {
			http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
			return
		}
		have := r.Header.Get("If-None-Match")
		f.seen[r.URL.Path] = append(f.seen[r.URL.Path], have)
		w.Header().Set("ETag", tag)
		if have == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		fmt.Fprint(w, f.body[r.URL.Path])
	}))
	t.Cleanup(server.Close)
	f.a = fastvuln.Aikido{BaseURL: server.URL, Client: &http.Client{Transport: http.DefaultTransport}}
	return f
}

func testDatabases(t testing.TB, now func() time.Time) (*fastvuln.DB, *fastvuln.DB) {
	t.Helper()
	root := t.TempDir()
	opt := fastvuln.Options{CacheDir: root, Now: now}
	osv, err := fastvuln.Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	local, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Install(fixture.CheckBundle(now()), localdb.State{VerifiedAt: now(), CheckedAt: now()}, "ab12"); err != nil {
		t.Fatal(err)
	}
	opt.Name = fastvuln.AikidoName
	a, err := fastvuln.Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	return osv, a
}

func TestAikidoAtomicPairAndComposite(t *testing.T) {
	f := serveAikido(t, aikidoNPMBody, aikidoPyPIBody)
	now := time.Now()
	osv, db := testDatabases(t, func() time.Time { return now })
	sync := func() (*fastvuln.SyncResult, error) { return db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{}) }
	initial, err := sync()
	if err != nil || initial.Outcome != fastvuln.SyncInstalled {
		t.Fatalf("install: %+v %v", initial, err)
	}
	var dropped int
	for _, resource := range initial.State.FeedResources {
		dropped += resource.DroppedRows
	}
	if dropped != 3 || len(initial.State.FeedResources) != 2 {
		t.Fatalf("resource state: %+v", initial.State.FeedResources)
	}
	current := feedCurrent(t, db)
	now = now.Add(time.Minute)
	confirmed, err := sync()
	if err != nil || confirmed.Outcome != fastvuln.SyncUnchanged || confirmed.Bytes != 0 ||
		!confirmed.State.VerifiedAt.Equal(now) || feedCurrent(t, db) != current ||
		!maps.Equal(initial.State.FeedResources, confirmed.State.FeedResources) {
		t.Fatalf("conditional confirmation: %+v %v", confirmed, err)
	}

	queries := []fastvuln.Query{
		{Ecosystem: "npm", Name: "evil", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "feed-only", Version: "1.2.3"},
		{Ecosystem: "npm", Name: "feed-only", Version: "1.2.4"},
		{Ecosystem: "npm", Name: "ignored", Version: "1.0.0"},
		{Ecosystem: "PyPI", Name: "feed.py", Version: "9"},
		{Ecosystem: "PyPI", Name: "clean", Version: "1"},
	}
	opts := fastvuln.CheckOptions{Aikido: &f.a, RequireOSV: true}
	pinned, err := osv.NewChecker(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	rep := pinned.Check(queries)
	if rep.ExitCode() != fastvuln.ExitFindings || rep.Summary.Malware != 3 ||
		len(rep.Results[0].Findings) != 2 || rep.Results[0].Findings[1].Source != fastvuln.AikidoName ||
		rep.Results[2].Verdict != fastvuln.VerdictNotVulnerable || rep.Results[3].Verdict != fastvuln.VerdictNotVulnerable ||
		rep.Results[4].Findings[0].URL() != fastvuln.AikidoPage || !rep.Results[4].OSVUnavailable ||
		rep.Results[5].Reason != fastvuln.ReasonNoDatabase {
		t.Fatalf("composite findings: %+v", rep)
	}
	if rep.Results[4].Reason != fastvuln.ReasonNoDatabase {
		t.Errorf("feed finding erased OSV coverage gap: %+v", rep.Results[4])
	}
	osvOnly, err := osv.Check(t.Context(), queries, fastvuln.CheckOptions{})
	if err != nil || rep.OSVSummary() != osvOnly.Summary {
		t.Fatalf("optional findings changed OSV metrics counts: %+v vs %+v (%v)", rep.OSVSummary(), osvOnly, err)
	}

	f.mu.Lock()
	f.etag[aikidoNPM] = `"npm2"`
	f.body[aikidoNPM] = strings.ReplaceAll(aikidoNPMBody, "feed-only", "new-feed")
	f.fail = aikidoPyPI
	f.mu.Unlock()
	now = now.Add(time.Minute)
	if _, err := sync(); err == nil || !strings.Contains(err.Error(), "PyPI resource") {
		t.Fatalf("expected second resource failure, got %v", err)
	}
	kept, err := db.State()
	if err != nil || !maps.Equal(kept.FeedResources, confirmed.State.FeedResources) ||
		!kept.VerifiedAt.Equal(confirmed.State.VerifiedAt) || !kept.CheckedAt.Equal(confirmed.State.CheckedAt) ||
		feedCurrent(t, db) != current {
		t.Fatalf("partial refresh changed the committed pair: %+v, %v", kept, err)
	}
	degraded, err := osv.Check(t.Context(), queries, opts)
	if err != nil || degraded.Summary.Malware != 3 || len(degraded.Warnings) != 1 {
		t.Fatalf("last good not used after failure: %+v %v", degraded, err)
	}
	f.mu.Lock()
	f.fail = ""
	f.mu.Unlock()
	fresh, err := sync()
	if err != nil || fresh.Outcome != fastvuln.SyncInstalled || feedCurrent(t, db) == current {
		t.Fatalf("replacement: %+v %v", fresh, err)
	}
	f.mu.Lock()
	requests := slices.Clone(f.seen[aikidoPyPI])
	f.mu.Unlock()
	if !slices.Equal(requests, []string{"", `"py1"`, `"py1"`, ""}) {
		t.Fatalf("companion was not refetched unconditionally: %q", requests)
	}
	query := []fastvuln.Query{{Ecosystem: "npm", Name: "new-feed", Version: "1.2.3"}}
	if got := pinned.Check(query); got.ExitCode() != 0 {
		t.Fatalf("pinned session observed a replacement: %+v", got)
	}
	got, err := osv.Check(t.Context(), query, opts)
	if err != nil || got.ExitCode() != 1 {
		t.Fatalf("new session did not see replacement: %+v %v", got, err)
	}

	wrong := fastvuln.Aikido{BaseURL: f.a.BaseURL + "/other"}
	got, err = osv.Check(t.Context(), query, fastvuln.CheckOptions{Aikido: &wrong})
	if err != nil || got.ExitCode() != 0 || len(got.Warnings) != 1 {
		t.Fatalf("check trusted mismatched URL identities: %+v %v", got, err)
	}
	snap := aikidoSnapshot(t, db)
	file := filepath.Join(snap.Directory(), "npm", "fst.bin")
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	body[0] ^= 1
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = osv.Check(t.Context(), query, opts)
	if err != nil || got.ExitCode() != 0 || len(got.Warnings) != 1 {
		t.Fatalf("check used a corrupted feed: %+v %v", got, err)
	}
	if repaired, err := db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{MinInterval: time.Hour}); err != nil || repaired.Outcome != fastvuln.SyncInstalled || db.VerifyAikido(f.a) != nil {
		t.Fatalf("could not repair corrupt pair: %+v %v", repaired, err)
	}
}

func TestAikidoDoesNotMaskUnavailableOSV(t *testing.T) {
	f := serveAikido(t, aikidoNPMBody, aikidoPyPIBody)
	for _, damage := range []string{"corrupt", "swapped"} {
		t.Run(damage, func(t *testing.T) {
			osv, feed := testDatabases(t, time.Now)
			if _, err := feed.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{}); err != nil {
				t.Fatal(err)
			}
			l, err := localdb.Open(filepath.Dir(osv.Dir()), fastvuln.DefaultName)
			if err != nil {
				t.Fatal(err)
			}
			snap, err := l.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if damage == "corrupt" {
				if err := os.Remove(filepath.Join(snap.Directory(), "npm", "fst.bin")); err != nil {
					t.Fatal(err)
				}
			} else if _, err := l.Update(func(st *localdb.State) { st.Source = fastvuln.AikidoName }); err != nil {
				t.Fatal(err)
			}
			opts := fastvuln.CheckOptions{Aikido: &f.a}
			queries := []fastvuln.Query{{Ecosystem: "npm", Name: "feed-only", Version: "1.2.3"}}
			rep, err := osv.Check(t.Context(), queries, opts)
			if err != nil || rep.Database.Status != localdb.Missing || rep.Database.LastError == "" ||
				rep.ExitCode() != fastvuln.ExitFindings || !rep.Results[0].OSVUnavailable ||
				len(rep.Results[0].Findings) != 1 || rep.Results[0].Findings[0].Source != fastvuln.AikidoName {
				t.Fatalf("feed hit or OSV failure lost: %+v, %v", rep, err)
			}
			queries[0].Name = "clean"
			rep, err = osv.Check(t.Context(), queries, opts)
			if err != nil || rep.ExitCode() != fastvuln.ExitNoAnswer {
				t.Fatalf("feed replaced mandatory OSV: %+v, %v", rep, err)
			}
		})
	}
}

func TestAikidoIdentical200ConfirmsPair(t *testing.T) {
	f := serveAikido(t, aikidoNPMBody, aikidoPyPIBody)
	now := time.Now()
	_, db := testDatabases(t, func() time.Time { return now })
	if _, err := db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	current := feedCurrent(t, db)
	f.mu.Lock()
	f.etag[aikidoNPM] = `"npm2"`
	f.mu.Unlock()
	now = now.Add(time.Minute)
	res, err := db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{})
	if err != nil || res.Outcome != fastvuln.SyncUnchanged || res.Bytes != int64(len(aikidoNPMBody)) ||
		!res.State.VerifiedAt.Equal(now) || !res.State.FetchedAt.Equal(now) || feedCurrent(t, db) != current {
		t.Fatalf("identical 200 did not confirm existing pair: %+v, %v", res, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.seen[aikidoPyPI], []string{"", `"py1"`}) {
		t.Fatalf("unchanged companion requests: %q", f.seen[aikidoPyPI])
	}
	for _, r := range res.State.FeedResources {
		if r.Validator == `"npm2"` && r.DroppedRows == 3 {
			return
		}
	}
	t.Fatalf("new validator or old dropped-row count lost: %+v", res.State.FeedResources)
}

func aikidoSnapshot(t testing.TB, db *fastvuln.DB) *localdb.Snapshot {
	t.Helper()
	l, err := localdb.Open(filepath.Dir(db.Dir()), fastvuln.AikidoName)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := l.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func aikidoWildcardRows(t *testing.T, n int) string {
	t.Helper()
	rows := make([]map[string]string, 0, n)
	for i := range n {
		rows = append(rows, map[string]string{"package_name": fmt.Sprintf("fixture-%d", i), "version": "*", "reason": "MALWARE"})
	}
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestAikidoFirstSyncAcceptsWildcardBaseline(t *testing.T) {
	f := serveAikido(t, aikidoWildcardRows(t, 51), aikidoPyPIBody)
	osv, db := testDatabases(t, time.Now)
	res, err := db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.ShardRecordCounts["npm"] != 51 {
		t.Fatalf("first sync did not accept 51 wildcard rows: %+v, %v", res, err)
	}
	q := fastvuln.Query{Ecosystem: "npm", Name: "fixture-50", Version: "99.3.7"}
	rep, err := osv.Check(t.Context(), []fastvuln.Query{q}, fastvuln.CheckOptions{Aikido: &f.a})
	if err != nil || rep.ExitCode() != fastvuln.ExitFindings || rep.Summary.Malware != 1 {
		t.Fatalf("wildcard from the baseline did not match: %+v, %v", rep, err)
	}
}

func TestAikidoWildcardLimitAndPublishRefusal(t *testing.T) {
	f := serveAikido(t, aikidoNPMBody, aikidoPyPIBody)
	_, db := testDatabases(t, time.Now)
	sync := func() (*fastvuln.SyncResult, error) { return db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{}) }
	if _, err := sync(); err != nil {
		t.Fatal(err)
	}
	current := feedCurrent(t, db)
	body := aikidoWildcardRows(t, 51)
	f.mu.Lock()
	f.etag[aikidoNPM], f.body[aikidoNPM] = `"npm2"`, body
	f.mu.Unlock()
	if _, err := sync(); err == nil || !strings.Contains(err.Error(), "all-version blocks") || feedCurrent(t, db) != current {
		t.Fatalf("wildcard expansion was not safely rejected: %v", err)
	}

	snap := aikidoSnapshot(t, db)
	m, err := fst.ReadDirManifest(snap.Directory())
	if err != nil {
		t.Fatal(err)
	}
	refs := m.Files()
	files := make([]fst.File, 0, len(refs))
	for _, ref := range refs {
		data, err := os.ReadFile(filepath.Join(snap.Directory(), ref.Path))
		if err != nil && !(os.IsNotExist(err) && strings.HasSuffix(ref.Path, "/secondary.bin")) {
			t.Fatal(err)
		}
		files = append(files, fst.File{Path: ref.Path, Data: data})
	}
	for _, forged := range []bool{false, true} {
		if forged {
			for shard, meta := range m.ShardMeta {
				meta.Provenance = fst.OSVShardProvenance
				m.ShardMeta[shard] = meta
			}
		}
		manifest, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var bundle bytes.Buffer
		if err := fst.JoinBundle(&bundle, append([]fst.File{{Path: fst.ManifestPath, Data: manifest}}, files...)); err != nil {
			t.Fatal(err)
		}
		back := &memStream{}
		store := stream.Store{Backend: back}
		_, err = store.Publish(t.Context(), bundle.Bytes(), stream.PublishOptions{Force: true})
		if err == nil || !strings.Contains(err.Error(), "not approved for redistribution") || len(back.blobs) != 0 || back.pointer != nil {
			t.Fatalf("forged=%v: expected policy refusal and zero writes: %v", forged, err)
		}
	}
}

func TestAikidoFirstFailureBackoff(t *testing.T) {
	f := serveAikido(t, aikidoNPMBody, aikidoPyPIBody)
	now := time.Now()
	osv, db := testDatabases(t, func() time.Time { return now })
	f.mu.Lock()
	f.fail = aikidoPyPI
	f.mu.Unlock()
	opts := fastvuln.SyncOptions{MinInterval: time.Hour}
	if _, err := db.SyncAikido(t.Context(), f.a, opts); err == nil || !strings.Contains(err.Error(), "PyPI resource") {
		t.Fatalf("initial failure: %v", err)
	}
	rep, err := osv.Check(t.Context(), nil, fastvuln.CheckOptions{Aikido: &f.a})
	if err != nil || rep.ExitCode() != 0 || len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "last sync failed") {
		t.Fatalf("missing optional pair blocked or failure was not reported: %+v %v", rep, err)
	}
	f.mu.Lock()
	f.fail = ""
	f.mu.Unlock()
	if _, err := db.SyncAikido(t.Context(), f.a, opts); err == nil || !strings.Contains(err.Error(), "last sync failed") {
		t.Fatalf("new sync did not back off: %v", err)
	}
	now = now.Add(5 * time.Minute)
	if installed, err := db.SyncAikido(t.Context(), f.a, opts); err != nil || installed.Outcome != fastvuln.SyncInstalled {
		t.Fatalf("retry after backoff: %+v, %v", installed, err)
	}
}

func TestAikidoNetworkGuard(t *testing.T) {
	var blocked bool
	tr := datasourcetest.LoopbackTransport(func(error) { blocked = true })
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fastvuln.AikidoPage+"malware_predictions.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := tr.RoundTrip(req); !blocked || err == nil || resp != nil {
		t.Fatalf("real feed request did not trip the pre-dial guard: %v %v", resp, err)
	}
}

func BenchmarkAikidoCheck(b *testing.B) {
	var npm, pypi strings.Builder
	for _, table := range []*strings.Builder{&npm, &pypi} {
		table.WriteByte('[')
		for i := range 10_000 {
			if i != 0 {
				table.WriteByte(',')
			}
			fmt.Fprintf(table, `{"package_name":"fixture-%d","version":"1.0.0","reason":"MALWARE"}`, i)
		}
		table.WriteByte(']')
	}
	f := serveAikido(b, npm.String(), pypi.String())
	osv, db := testDatabases(b, time.Now)
	if _, err := db.SyncAikido(b.Context(), f.a, fastvuln.SyncOptions{}); err != nil {
		b.Fatal(err)
	}
	queries := []fastvuln.Query{{Ecosystem: "npm", Name: "fixture-5120", Version: "1.0.0"}}
	for _, c := range []struct {
		name string
		a    *fastvuln.Aikido
	}{{"OSV", nil}, {"OSV+Aikido", &f.a}} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := osv.Check(b.Context(), queries, fastvuln.CheckOptions{Aikido: c.a, RequireOSV: true}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestAikidoRecordCapCountsOnlyMalwareRows(t *testing.T) {
	other := strings.Repeat(`{"package_name":"ignored","version":"*","reason":"TELEMETRY"},`, fastvuln.MaxSourceRecords)
	f := serveAikido(t, `[`+other+`{"package_name":"evil","version":"1.0.0","reason":"MALWARE"}]`, aikidoPyPIBody)
	_, db := testDatabases(t, time.Now)
	res, err := db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.ShardRecordCounts["npm"] != 1 {
		t.Fatalf("feed with %d non-malware rows was not accepted: %+v, %v", fastvuln.MaxSourceRecords, res, err)
	}

	malware := make([]string, 0, fastvuln.MaxSourceRecords+1)
	for i := range fastvuln.MaxSourceRecords + 1 {
		malware = append(malware, fmt.Sprintf(`{"package_name":"m%d","version":"1.0.0","reason":"MALWARE"}`, i))
	}
	f = serveAikido(t, `[`+strings.Join(malware, ",")+`]`, aikidoPyPIBody)
	_, db = testDatabases(t, time.Now)
	if _, err := db.SyncAikido(t.Context(), f.a, fastvuln.SyncOptions{}); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("exceeds %d MALWARE rows", fastvuln.MaxSourceRecords)) {
		t.Fatalf("feed over the MALWARE row cap was accepted: %v", err)
	}
}

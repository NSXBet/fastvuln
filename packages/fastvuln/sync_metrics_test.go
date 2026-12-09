package fastvuln_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

func recordSync(t *testing.T, run func(context.Context) (*fastvuln.SyncResult, error)) (*fastvuln.SyncResult, []events.Span) {
	t.Helper()
	rec := events.NewRecorder(time.Now())
	res, err := run(events.WithRecorder(t.Context(), rec))
	if err != nil {
		t.Fatal(err)
	}
	return res, rec.Spans()
}

func syncAttrs(t *testing.T, spans []events.Span, name string) []map[string]any {
	t.Helper()
	out := make([]map[string]any, 0, len(spans))
	for i, s := range spans {
		if string(s.Name) != name {
			continue
		}
		if name != "sync.source" && (s.Parent < 0 || s.Parent >= i) {
			t.Errorf("%s has invalid parent %d", name, s.Parent)
		}
		m := map[string]any{}
		for _, a := range s.Attrs() {
			m[string(a.Key)] = a.Any()
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		t.Errorf("missing phase %s in %+v", name, spans)
	}
	return out
}

func syncAttr(t *testing.T, spans []events.Span, name, key string, want any) {
	t.Helper()
	for _, attrs := range syncAttrs(t, spans, name) {
		if attrs[key] == want {
			return
		}
	}
	t.Errorf("%s.%s does not contain %#v", name, key, want)
}

func assertSyncMetricsPrivate(t *testing.T, spans []events.Span, forbidden ...string) {
	t.Helper()
	data, err := json.Marshal(&events.Event{Spans: spans})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range forbidden {
		if strings.Contains(string(data), s) {
			t.Errorf("metrics leaked %q: %s", s, data)
		}
	}
}

func TestStage14StreamPhases(t *testing.T) {
	clock := func() time.Time { return s0 }
	mem := &memStream{}
	store := &stream.Store{Backend: mem, Now: clock}
	if _, err := store.Publish(t.Context(), fixture.MalwareBundle("private-package", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	opts := fastvuln.SyncOptions{Store: store}
	sync := func(ctx context.Context) (*fastvuln.SyncResult, error) { return db.Sync(ctx, opts) }
	res, spans := recordSync(t, sync)
	syncAttr(t, spans, "sync.source", "source", events.Value("osv"))
	syncAttr(t, spans, "sync.source", "outcome", events.Value("installed"))
	syncAttrs(t, spans, "sync.query")
	manifest := syncAttrs(t, spans, "sync.manifest")
	if len(manifest) != 1 || manifest[0]["files"] != int64(1) {
		t.Errorf("manifest: %v", manifest)
	}
	download := syncAttrs(t, spans, "sync.download")
	if len(download) != 1 {
		t.Fatalf("download: %v", download)
	}
	if b, ok := download[0]["bytes"].(int64); !ok || b <= 0 {
		t.Errorf("download bytes: %v", download)
	}
	n, _ := download[0]["files"].(int64)
	if n < int64(res.Files-1) {
		t.Errorf("download files: %v for %d blobs", download, res.Files)
	}
	syncAttr(t, spans, "sync.verify", "files", n+1)
	syncAttr(t, spans, "sync.install", "files", n+1)
	assertSyncMetricsPrivate(t, spans, db.Dir(), "private-package", "mem://stream", "manifest.json", "v1")

	_, spans = recordSync(t, sync)
	syncAttr(t, spans, "sync.source", "outcome", events.Value("unchanged"))
	syncAttrs(t, spans, "sync.query")
	if len(spans) != 2 {
		t.Errorf("unchanged poll ran more phases: %+v", spans)
	}
	opts.MinInterval = time.Hour
	_, spans = recordSync(t, sync)
	syncAttr(t, spans, "sync.source", "outcome", events.Value("skipped"))
	if len(spans) != 1 {
		t.Errorf("throttled sync ran more phases: %+v", spans)
	}
}

func TestStage14AikidoPhases(t *testing.T) {
	f := serveAikido(t, aikidoNPMBody, aikidoPyPIBody)
	_, db := testDatabases(t, time.Now)
	sync := func(ctx context.Context) (*fastvuln.SyncResult, error) {
		return db.SyncAikido(ctx, f.a, fastvuln.SyncOptions{})
	}
	_, spans := recordSync(t, sync)
	syncAttr(t, spans, "sync.source", "source", events.Value("aikido"))
	syncAttr(t, spans, "sync.source", "outcome", events.Value("installed"))
	fetch := syncAttrs(t, spans, "sync.fetch")
	if len(fetch) != 2 || fetch[0]["status"] != events.Value("200") || fetch[1]["status"] != events.Value("200") ||
		fetch[0]["bytes"] != int64(len(aikidoNPMBody)) || fetch[1]["bytes"] != int64(len(aikidoPyPIBody)) ||
		fetch[0]["files"] != int64(1) || fetch[1]["files"] != int64(1) {
		t.Errorf("fetch: %+v", fetch)
	}
	syncAttrs(t, spans, "sync.build")
	syncAttr(t, spans, "build.read", "ecosystem", events.Value("npm"))
	syncAttr(t, spans, "build.read", "ecosystem", events.Value("PyPI"))
	syncAttr(t, spans, "build.fst", "ecosystem", events.Value("npm"))
	syncAttr(t, spans, "build.fst", "ecosystem", events.Value("PyPI"))
	syncAttr(t, spans, "build.pack", "ecosystems", int64(2))
	syncAttrs(t, spans, "sync.verify")
	syncAttrs(t, spans, "sync.install")
	assertSyncMetricsPrivate(t, spans, db.Dir(), f.a.BaseURL, "feed-only", "Feed_Py", "1.2.3", "AIKIDO-MALWARE", "npm1", aikidoNPM, aikidoPyPI)

	_, spans = recordSync(t, sync)
	syncAttr(t, spans, "sync.source", "outcome", events.Value("unchanged"))
	fetch = syncAttrs(t, spans, "sync.fetch")
	if len(fetch) != 2 || fetch[0]["status"] != events.Value("304") || fetch[1]["status"] != events.Value("304") ||
		fetch[0]["bytes"] != int64(0) || fetch[1]["files"] != int64(0) {
		t.Errorf("not-modified fetch: %+v", fetch)
	}
	for _, s := range spans {
		if slices.Contains([]events.Name{"sync.build", "build.read", "build.fst", "build.pack", "sync.install"}, s.Name) {
			t.Errorf("304 ran %s", s.Name)
		}
	}
}

func TestStage14OSVBuildPhases(t *testing.T) {
	dump := osvDump(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/all.zip" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(dump)
	}))
	t.Cleanup(srv.Close)
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	_, spans := recordSync(t, func(ctx context.Context) (*fastvuln.SyncResult, error) {
		return db.SyncFromOSV(ctx, fastvuln.OSVOptions{Ecosystems: []string{"npm"}, BaseURL: srv.URL})
	})
	syncAttr(t, spans, "sync.source", "source", events.Value("osv"))
	syncAttrs(t, spans, "sync.build")
	syncAttr(t, spans, "build.download", "bytes", int64(len(dump)))
	syncAttr(t, spans, "build.read", "ecosystem", events.Value("npm"))
	syncAttr(t, spans, "build.fst", "ecosystem", events.Value("npm"))
	syncAttr(t, spans, "build.pack", "ecosystems", int64(1))
	syncAttrs(t, spans, "sync.verify")
	syncAttrs(t, spans, "sync.install")
	assertSyncMetricsPrivate(t, spans, db.Dir(), srv.URL, "lodash", "4.17.21", "GHSA-1", "/npm/all.zip")
}

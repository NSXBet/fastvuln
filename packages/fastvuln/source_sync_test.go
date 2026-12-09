package fastvuln_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

type fakeFeed struct {
	url        string
	client     *http.Client
	decodes    int
	validators []string
}

func (*fakeFeed) Source() datasource.Source {
	return datasource.Source{Name: "fake-feed", Terms: "Test-only data; no redistribution"}
}

func (f *fakeFeed) Fetch(ctx context.Context, previousValidator string) (datasource.FetchResult, error) {
	f.validators = append(f.validators, previousValidator)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return datasource.FetchResult{}, err
	}
	if previousValidator != "" {
		req.Header.Set("If-None-Match", previousValidator)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return datasource.FetchResult{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return datasource.FetchResult{Body: resp.Body, Validator: resp.Header.Get("ETag")}, nil
	case http.StatusNotModified:
		resp.Body.Close()
		return datasource.FetchResult{NotModified: true}, nil
	default:
		resp.Body.Close()
		return datasource.FetchResult{}, fmt.Errorf("feed HTTP %d", resp.StatusCode)
	}
}

func (f *fakeFeed) Records(body io.Reader, yield func(datasource.Record) error) error {
	f.decodes++
	d := json.NewDecoder(body)
	token, err := d.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('[') {
		return errors.New("expected a record array")
	}
	for d.More() {
		var r datasource.Record
		if err := d.Decode(&r); err != nil {
			return err
		}
		if err := yield(r); err != nil {
			return err
		}
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after record array")
	}
	return nil
}

type fakeResponse struct {
	body []byte
	etag string
}

func serveFakeFeed(t *testing.T) (*fakeFeed, *atomic.Pointer[fakeResponse]) {
	t.Helper()
	b, err := os.ReadFile("testdata/source-feed.json")
	if err != nil {
		t.Fatal(err)
	}
	live := new(atomic.Pointer[fakeResponse])
	live.Store(&fakeResponse{body: b, etag: `"original"`})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		resp := live.Load()
		w.Header().Set("ETag", resp.etag)
		if req.Header.Get("If-None-Match") == resp.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(resp.body)
	}))
	t.Cleanup(srv.Close)
	return &fakeFeed{url: srv.URL, client: srv.Client()}, live
}

func openFeedDB(t *testing.T, opts fastvuln.Options) *fastvuln.DB {
	t.Helper()
	db, err := fastvuln.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func feedCurrent(t *testing.T, db *fastvuln.DB) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(db.Dir(), "CURRENT"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSyncSource(t *testing.T) {
	feed, _ := serveFakeFeed(t)
	now := s0
	opts := fastvuln.Options{CacheDir: t.TempDir(), Name: feed.Source().Name, Now: func() time.Time { return now }}
	db := openFeedDB(t, opts)
	osvDB := openFeedDB(t, fastvuln.Options{CacheDir: opts.CacheDir, Now: opts.Now})
	store := &stream.Store{Backend: &memStream{}, Now: opts.Now}
	if _, err := store.Publish(t.Context(), fixture.MalwareBundle("osv-only", now), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := osvDB.Sync(t.Context(), fastvuln.SyncOptions{Store: store}); err != nil {
		t.Fatal(err)
	}
	osvCurrent := feedCurrent(t, osvDB)

	res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st := res.State
	if res.Outcome != fastvuln.SyncInstalled || res.Bytes == 0 || st.Source != feed.Source().Name ||
		st.Validator != `"original"` || st.RecordCount != 3 || !st.FetchedAt.Equal(now) || !st.VerifiedAt.Equal(now) ||
		!slices.Equal(st.Shards, []string{"PyPI", "npm"}) {
		t.Fatalf("first sync = %+v, state = %+v", res, st)
	}
	if db.Dir() != filepath.Join(opts.CacheDir, feed.Source().Name) {
		t.Fatalf("db directory = %s", db.Dir())
	}
	if feedCurrent(t, osvDB) != osvCurrent {
		t.Fatal("feed changed the OSV database")
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
	engine, err := db.Engine()
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	for _, tc := range []struct {
		ecosystem, name, version, id string
		kind                         vulndb.Kind
	}{
		{"npm", "fixture-point", "0", "FIX-1", vulndb.KindMalware},
		{"npm", "fixture-point", "1.0.0", "", 0},
		{"PyPI", "fixture.all", "1.0", "FIX-2", vulndb.KindMalware},
		{"PyPI", "FIXTURE-ALL", "42.0", "FIX-2", vulndb.KindMalware},
		{"npm", "fixture-range", "1.5.0", "FIX-3", vulndb.KindVuln},
		{"npm", "fixture-range", "2.0.0", "", 0},
		{"npm", "fixture-clean", "1.0.0", "", 0},
	} {
		verdict, matches := engine.Lookup(tc.ecosystem, tc.name, tc.version)
		if tc.id == "" {
			if verdict != vulndb.VerdictNotVulnerable || len(matches) != 0 {
				t.Errorf("%s@%s: %s %+v", tc.name, tc.version, verdict, matches)
			}
		} else if verdict != vulndb.VerdictVulnerable || len(matches) != 1 ||
			matches[0].ID != tc.id || matches[0].Kind != tc.kind {
			t.Errorf("%s@%s: %s %+v, want %s (%s)", tc.name, tc.version, verdict, matches, tc.id, tc.kind)
		}
	}

	current := feedCurrent(t, db)
	now = now.Add(time.Hour)
	db = openFeedDB(t, opts)
	res, err = db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	next := res.State
	if res.Outcome != fastvuln.SyncUnchanged || res.Bytes != 0 || next.Validator != st.Validator ||
		!next.FetchedAt.Equal(st.FetchedAt) || !next.VerifiedAt.Equal(now) || next.BundleSha256 != st.BundleSha256 {
		t.Fatalf("conditional sync = %+v, state = %+v", res, next)
	}
	if !slices.Equal(feed.validators, []string{"", st.Validator}) || feed.decodes != 1 || feedCurrent(t, db) != current {
		t.Fatalf("unexpected work after not-modified: validators %v, decodes %d", feed.validators, feed.decodes)
	}
}

func repeatedFeed(count int) []byte {
	const record = `{"ecosystem":"npm","name":"fixture","id":"FIX","allVersions":true}`
	return []byte("[" + strings.Repeat(record+",", count-1) + record + "]")
}

func TestSyncSourceKeepsLastGoodFeed(t *testing.T) {
	feed, live := serveFakeFeed(t)
	now := s0
	db := openFeedDB(t, fastvuln.Options{CacheDir: t.TempDir(), Name: feed.Source().Name, Now: func() time.Time { return now }})
	good, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	current := feedCurrent(t, db)
	now = now.Add(time.Hour)
	for _, tc := range []struct {
		name, want string
		body       []byte
		factor     int
	}{
		{"oversize", "download exceeds", bytes.Repeat([]byte(" "), fastvuln.MaxSourceDownloadBytes+1), 0},
		{"too many records", "record count exceeds", repeatedFeed(fastvuln.MaxSourceRecords + 1), 0},
		{"shrink", "record count changed from 3 to 1", repeatedFeed(1), 0},
		{"growth", "record count changed from 3 to 7", repeatedFeed(7), 0},
		{"configured factor", "record count changed from 3 to 4", repeatedFeed(4), 1},
		{"empty", "feed contains no records", []byte("[]"), 0},
		{"invalid", "invalid exact version", []byte(`[{"ecosystem":"npm","name":"fixture","id":"FIX","version":"bad"}]`), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live.Store(&fakeResponse{body: tc.body, etag: `"rejected"`})
			_, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{MaxRecordChangeFactor: tc.factor})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("sync error = %v, want %q", err, tc.want)
			}
			st, err := db.State()
			if err != nil {
				t.Fatal(err)
			}
			if feedCurrent(t, db) != current || st.Validator != good.State.Validator ||
				st.RecordCount != good.State.RecordCount || !st.FetchedAt.Equal(good.State.FetchedAt) ||
				!st.VerifiedAt.Equal(good.State.VerifiedAt) || !st.FailedAt.Equal(now) ||
				!strings.Contains(st.LastError, tc.want) {
				t.Fatalf("state after rejection = %+v", st)
			}
			report, err := db.Check(t.Context(), []fastvuln.Query{{Ecosystem: "npm", Name: "fixture-point", Version: "0"}}, fastvuln.CheckOptions{})
			if err != nil || report.Summary.Malware != 1 {
				t.Fatalf("check after rejection = %+v, %v", report, err)
			}
		})
	}
	live.Store(&fakeResponse{body: repeatedFeed(6), etag: `"next"`})
	next, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if next.Outcome != fastvuln.SyncInstalled || next.State.Validator != `"next"` || next.State.RecordCount != 6 ||
		next.State.LastError != "" || !next.State.FailedAt.IsZero() || feedCurrent(t, db) == current {
		t.Fatalf("recovery sync = %+v, state = %+v", next, next.State)
	}
	for _, validator := range feed.validators[1:] {
		if validator != good.State.Validator {
			t.Fatalf("retried with rejected validator: %q", validator)
		}
	}
}

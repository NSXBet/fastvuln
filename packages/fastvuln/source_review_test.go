package fastvuln_test

import (
	"fmt"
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
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

func reviewFeedDB(t *testing.T) (*fastvuln.DB, *fakeFeed, *atomic.Pointer[fakeResponse], *time.Time) {
	t.Helper()
	feed, live := serveFakeFeed(t)
	now := s0
	db := openFeedDB(t, fastvuln.Options{CacheDir: t.TempDir(), Name: feed.Source().Name, Now: func() time.Time { return now }})
	if _, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{}); err != nil {
		t.Fatal(err)
	}
	return db, feed, live, &now
}

func TestFeedReviewRejectsBadRecords(t *testing.T) {
	db, feed, live, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	row := func(ecosystem, name, id, version string) string {
		return fmt.Sprintf(`{"ecosystem":%q,"name":%q,"id":%q,"version":%q}`, ecosystem, name, id, version)
	}
	record := row("npm", "fixture", "FIX", "1.0.0")
	padded := []string{record, row("npm", "fixture", "FIX-2", "v1.0.0"), row("PyPI", "FIXTURE.ALL", "FIX", "1.0")}
	ids := make([]string, 65)
	for i := range ids {
		ids[i] = row("npm", "fixture", fmt.Sprint(i), "1.0.0")
	}
	for _, tc := range []struct {
		name, body, want string
		factor           int
	}{
		{"duplicate padding", strings.Join(padded, ","), "npm: record count changed from 2 to 1", 1},
		{"npm length", row("npm", strings.Repeat("x", 215), "FIX", "1.0.0"), "package name exceeds 214", 0},
		{"pypi length", row("PyPI", strings.Repeat("x", 201), "FIX", "1.0"), "package name exceeds 200", 0},
		{"version length", row("npm", "fixture", "FIX", "1.0.0-"+strings.Repeat("x", 256)), "version exceeds 256", 0},
		{"package rows", strings.Repeat(record+",", 1024) + record, "records per package exceeds 1024", 0},
		{"package ids", strings.Join(ids, ","), "distinct IDs per package exceeds 64", 0},
		{"npm whitespace", row("npm", " fixture", "FIX", "1.0.0"), "invalid npm package name", 0},
		{"npm uppercase", row("npm", "Fixture", "FIX", "1.0.0"), "invalid npm package name", 0},
		{"pypi invalid", row("PyPI", "fixture/other", "FIX", "1.0"), "invalid PyPI package name", 0},
		{"npm loose version", row("npm", "fixture", "FIX", "01.2.3"), "invalid exact version", 0},
		{"pypi legacy version", row("PyPI", "fixture", "FIX", "not-a-release"), "invalid exact version", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live.Store(&fakeResponse{body: []byte("[" + tc.body + "]"), etag: `"bad"`})
			_, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{MaxRecordChangeFactor: tc.factor})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("sync error = %v, want %q", err, tc.want)
			}
			if feedCurrent(t, db) != current {
				t.Fatal("bad feed replaced the live database")
			}
		})
	}
}

func TestFeedReviewNamesDoNotReplaceAnotherSource(t *testing.T) {
	db, feed, _, _ := reviewFeedDB(t)
	dump := osvDump(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(dump) }))
	defer srv.Close()
	current := feedCurrent(t, db)
	opts := fastvuln.OSVOptions{BaseURL: srv.URL, Ecosystems: []string{"npm"}}
	_, err := db.SyncFromOSV(t.Context(), opts)
	if err == nil || !strings.Contains(err.Error(), "replace-source") || feedCurrent(t, db) != current {
		t.Fatalf("OSV replaced a different source or returned the wrong error: %v", err)
	}
	other := openFeedDB(t, fastvuln.Options{CacheDir: t.TempDir(), Name: feed.Source().Name})
	if _, err := other.SyncFromOSV(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	current = feedCurrent(t, other)
	_, err = other.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err == nil || !strings.Contains(err.Error(), "replace-source") || feedCurrent(t, other) != current {
		t.Fatalf("feed replaced OSV or returned the wrong error: %v", err)
	}
	opts.ReplaceSource = true
	if res, err := db.SyncFromOSV(t.Context(), opts); err != nil || res.State.Source != "osv" {
		t.Fatalf("explicit replacement with OSV: %+v, %v", res, err)
	}
	if res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{ReplaceSource: true}); err != nil || res.State.Source != feed.Source().Name {
		t.Fatalf("explicit replacement with feed: %+v, %v", res, err)
	}
}

func TestFeedReviewRepairsBrokenSnapshotAfter304(t *testing.T) {
	db, feed, _, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	if err := os.Truncate(filepath.Join(db.Dir(), strings.TrimSpace(current), "npm", "fst.bin"), 1); err != nil {
		t.Fatal(err)
	}
	res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || !slices.Equal(feed.validators, []string{"", `"original"`, ""}) {
		t.Fatalf("repair = %+v, %v; validators = %v", res, err, feed.validators)
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestFeedReviewScopesValidatorByURL(t *testing.T) {
	db, feed, live, _ := reviewFeedDB(t)
	feed.url += "/second-resource"
	res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil || !slices.Equal(feed.validators, []string{"", ""}) {
		t.Fatalf("new URL sync = %+v, %v; validators = %v", res, err, feed.validators)
	}
	live.Store(&fakeResponse{body: live.Load().body, etag: `"new"`})
	if _, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{}); err != nil {
		t.Fatal(err)
	}
	if feed.validators[2] != `"original"` {
		t.Fatalf("new URL did not retain its own validator: %v", feed.validators)
	}
}

func TestFeedReviewRefusesCrossOriginRedirect(t *testing.T) {
	feed, _ := serveFakeFeed(t)
	requests := new(atomic.Int32)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()
	feed.url = redirect.URL
	_, err := feed.Fetch(t.Context(), `"private-validator"`)
	if err == nil || requests.Load() != 0 {
		t.Fatalf("cross-origin redirect sent %d requests, err = %v", requests.Load(), err)
	}
}

func TestFeedReviewStripsValidatorOnSameOriginRedirect(t *testing.T) {
	var received atomic.Pointer[string]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		etag := r.Header.Get("If-None-Match")
		received.Store(&etag)
		w.Header().Set("ETag", `"other"`)
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()
	feed := &fakeFeed{url: srv.URL, client: srv.Client()}
	fetched, err := feed.Fetch(t.Context(), `"original-resource"`)
	if err != nil {
		t.Fatal(err)
	}
	defer fetched.Body.Close()
	if etag := received.Load(); etag == nil || *etag != "" || fetched.Validator != "" {
		t.Fatalf("redirect used or kept a URL-specific validator: received %v, next %q", etag, fetched.Validator)
	}
}

func TestFeedReviewSameBodyDoesNotRebuild(t *testing.T) {
	db, feed, live, now := reviewFeedDB(t)
	current := feedCurrent(t, db)
	body := live.Load().body
	live.Store(&fakeResponse{body: body, etag: `"new"`})
	*now = now.Add(time.Hour)
	res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if feed.decodes != 1 || feedCurrent(t, db) != current || res.State.Validator != `"new"` ||
		!res.State.FetchedAt.Equal(*now) || !res.State.VerifiedAt.Equal(*now) || res.Bytes != int64(len(body)) {
		t.Fatalf("same-body sync = %+v, state = %+v, %d decodes", res, res.State, feed.decodes)
	}
}

func TestFeedReviewRejectsZeroWidthRange(t *testing.T) {
	db, feed, live, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	body := strings.Replace(string(live.Load().body), `"allVersions":true`, `"range":{"introduced":"0","end":"0"}`, 1)
	live.Store(&fakeResponse{body: []byte(body), etag: `"empty-range"`})
	_, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err == nil || !strings.Contains(err.Error(), "empty range") || feedCurrent(t, db) != current {
		t.Fatalf("empty interval update: %v", err)
	}
}

func TestFeedReviewKeepsDriftBaselineAcrossOrigins(t *testing.T) {
	t.Run("persisted", func(t *testing.T) { checkDriftAcrossOrigins(t, false) })
	t.Run("legacy", func(t *testing.T) { checkDriftAcrossOrigins(t, true) })
}

func checkDriftAcrossOrigins(t *testing.T, legacy bool) {
	t.Helper()
	db, feed, live, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	_, err := (&localdb.DB{Dir: db.Dir()}).Update(func(s *localdb.State) {
		s.Origin = "feed:previous-origin"
		if legacy {
			s.ShardRecordCounts = nil
			s.RecordCount = 99 // Raw rows are not a trustworthy baseline.
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	feed.url += "/new-origin"
	live.Store(&fakeResponse{body: countedFeed(5, 1), etag: `"oversize-growth"`})
	_, err = db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err == nil || !strings.Contains(err.Error(), "npm: record count changed from 2 to 5") || feedCurrent(t, db) != current {
		t.Fatalf("growth from a different origin: %v", err)
	}
}

func TestFeedReviewStreamRefusesFeedDirectory(t *testing.T) {
	db, _, _, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	backend := &memStream{}
	store := &stream.Store{Backend: backend}
	if _, err := store.Publish(t.Context(), fixture.MalwareBundle("stream-fixture", s0), stream.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	polls := backend.polls
	_, err := db.Sync(t.Context(), fastvuln.SyncOptions{Store: store, Force: true})
	if err == nil || !strings.Contains(err.Error(), "replace-source") || backend.polls != polls || feedCurrent(t, db) != current {
		t.Fatalf("stream sync into a feed directory: %v, polls %d (started at %d)", err, backend.polls, polls)
	}
	if res, err := db.Sync(t.Context(), fastvuln.SyncOptions{Store: store, ReplaceSource: true}); err != nil || res.State.Source != "osv" {
		t.Fatalf("explicit replacement with stream: %+v, %v", res, err)
	}
}

func TestFeedReviewIdenticalBodyWithoutValidator(t *testing.T) {
	db, feed, live, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	live.Store(&fakeResponse{body: live.Load().body})
	for range 2 {
		res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
		if err != nil || res.State.Validator != "" || res.State.BodySha256 == "" || res.Bytes == 0 {
			t.Fatalf("unconditional same-body response: %+v, %v", res, err)
		}
	}
	if feed.decodes != 1 || feedCurrent(t, db) != current ||
		!slices.Equal(feed.validators, []string{"", `"original"`, ""}) {
		t.Fatalf("same body without validator: %d decodes, validators %v", feed.decodes, feed.validators)
	}
	state, err := os.ReadFile(filepath.Join(db.Dir(), strings.TrimSpace(current), "state.json"))
	if err != nil || strings.Contains(string(state), `"validator":`) {
		t.Fatalf("stored an empty validator: %s, %v", state, err)
	}
}

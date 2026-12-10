package fastvuln_test

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

func TestFeedRound2RepairsCorruptLegacyBaseline(t *testing.T) {
	db, feed, _, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	_, err := (&localdb.DB{Dir: db.Dir()}).Update(func(s *localdb.State) { s.ShardRecordCounts = nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(db.Dir(), strings.TrimSpace(current), "npm", "fst.bin"), 1); err != nil {
		t.Fatal(err)
	}
	res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || feedCurrent(t, db) == current {
		t.Fatalf("legacy repair = %+v, %v", res, err)
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestFeedRound2RebuildsForAnOldDecoderRevision(t *testing.T) {
	for _, etag := range []string{`"original"`, `"updated"`} {
		t.Run(etag, func(t *testing.T) {
			db, feed, live, _ := reviewFeedDB(t)
			current := feedCurrent(t, db)
			path := filepath.Join(db.Dir(), strings.TrimSpace(current), "state.json")
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var st map[string]json.RawMessage
			if err := json.Unmarshal(body, &st); err != nil {
				t.Fatal(err)
			}
			st["feed_build_revision"] = json.RawMessage(`"old"`)
			body, err = json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			live.Store(&fakeResponse{etag: etag, body: live.Load().body})
			res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
			if err != nil || res.Outcome != fastvuln.SyncInstalled || feed.decodes != 2 ||
				!slices.Equal(feed.validators, []string{"", ""}) || feedCurrent(t, db) == current {
				t.Fatalf("revision sync = %+v, %v, decodes %d, validators %q", res, err, feed.decodes, feed.validators)
			}
		})
	}
}

func TestFeedRound2UnreadableStateNeedsExplicitReplacement(t *testing.T) {
	for _, method := range []string{"stream", "osv dumps", "feed"} {
		t.Run(method, func(t *testing.T) {
			db, feed, _, _ := reviewFeedDB(t)
			current := feedCurrent(t, db)
			path := filepath.Join(db.Dir(), strings.TrimSpace(current), "state.json")
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			dump := osvDump(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(dump) }))
			defer srv.Close()
			store := &stream.Store{Backend: &memStream{}}
			if _, err := store.Publish(t.Context(), fixture.MalwareBundle("stream-fixture", s0), stream.PublishOptions{}); err != nil {
				t.Fatal(err)
			}
			sync := func(replace bool) (*fastvuln.SyncResult, error) {
				switch method {
				case "stream":
					return db.Sync(t.Context(), fastvuln.SyncOptions{Store: store, Force: true, ReplaceSource: replace})
				case "osv dumps":
					return db.SyncFromOSV(t.Context(), fastvuln.OSVOptions{BaseURL: srv.URL, Ecosystems: []string{"npm"}, ReplaceSource: replace})
				default:
					return db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{ReplaceSource: replace})
				}
			}
			if _, err := sync(false); err == nil || !strings.Contains(err.Error(), "--replace-source") || feedCurrent(t, db) != current {
				t.Fatalf("sync without replacement permission = %v", err)
			}
			res, err := sync(true)
			if err != nil || res.Outcome != fastvuln.SyncInstalled || feedCurrent(t, db) == current {
				t.Fatalf("explicit replacement = %+v, %v", res, err)
			}
		})
	}
}

func TestFeedRound2RetriesAfter304WithSameSizeCorruption(t *testing.T) {
	db, feed, _, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	path := filepath.Join(db.Dir(), strings.TrimSpace(current), "npm", "ranges.bin")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)-1] ^= 1
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	e, err := db.Engine()
	if err != nil {
		t.Fatalf("setup must leave the engine openable: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{})
	if err != nil || res.Outcome != fastvuln.SyncInstalled ||
		!slices.Equal(feed.validators, []string{"", `"original"`, ""}) || feedCurrent(t, db) == current {
		t.Fatalf("same-size repair = %+v, %v, validators %q", res, err, feed.validators)
	}
	if err := db.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestFeedRound2DeduplicatesSingletonRangesForDrift(t *testing.T) {
	db, feed, live, _ := reviewFeedDB(t)
	body := strings.TrimSpace(string(live.Load().body))
	body = strings.TrimSuffix(body, "]") + `,{"ecosystem":"npm","name":"fixture-point","kind":"malware","id":"FIX-4","range":{"introduced":"v0.0.0","end":"0.0.0+build","endInclusive":true}}]`
	live.Store(&fakeResponse{body: []byte(body), etag: `"singleton"`})
	res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{MaxRecordChangeFactor: 1})
	if err != nil || res.Outcome != fastvuln.SyncInstalled || res.State.ShardRecordCounts["npm"] != 2 {
		t.Fatalf("singleton drift = %+v, %v", res, err)
	}
}

func TestFeedRound2RejectsGoModuleMajorMismatch(t *testing.T) {
	feed, live := serveFakeFeed(t)
	db := openFeedDB(t, fastvuln.Options{CacheDir: t.TempDir(), Name: feed.Source().Name})
	live.Store(&fakeResponse{body: []byte(`[{"ecosystem":"Go","name":"example.org/mod/v2","id":"FIX","version":"v1.0.0"}]`)})
	if _, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{}); err == nil || !strings.Contains(err.Error(), "should be v2") {
		t.Fatalf("mismatched Go version: %v", err)
	}
	live.Store(&fakeResponse{body: []byte(`[{"ecosystem":"Go","name":"example.org/mod/v2","id":"FIX","version":"v2.0.0"}]`)})
	if res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{}); err != nil || res.Outcome != fastvuln.SyncInstalled {
		t.Fatalf("matching Go version: %+v, %v", res, err)
	}
}

func TestFeedRound2RejectsRangeBelowNPMMinimum(t *testing.T) {
	db, feed, live, _ := reviewFeedDB(t)
	current := feedCurrent(t, db)
	body := strings.Replace(string(live.Load().body), `"introduced":"1.0.0","end":"2.0.0"`, `"introduced":"","end":"0.0.0-0"`, 1)
	live.Store(&fakeResponse{body: []byte(body), etag: `"empty-range"`})
	if _, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{}); err == nil || !strings.Contains(err.Error(), "empty range") ||
		feedCurrent(t, db) != current {
		t.Fatalf("range below minimum: %v", err)
	}
}

func TestFeedRound2HonorsCallerDecoderRevision(t *testing.T) {
	db, feed, _, _ := reviewFeedDB(t)
	for i, want := range []fastvuln.SyncOutcome{fastvuln.SyncInstalled, fastvuln.SyncUnchanged} {
		res, err := db.SyncSource(t.Context(), feed, fastvuln.SourceSyncOptions{DecoderRevision: "test-v2"})
		if err != nil || res.Outcome != want || feed.decodes != 2 {
			t.Fatalf("revision sync %d = %+v, %v, decodes %d", i, res, err, feed.decodes)
		}
	}
}

func BenchmarkFeedSnapshotValidation(b *testing.B) {
	feed, live := serveFakeFeed(b)
	live.Store(&fakeResponse{body: countedFeed(40_000, 0)})
	db := openFeedDB(b, fastvuln.Options{CacheDir: b.TempDir(), Name: feed.Source().Name})
	if _, err := db.SyncSource(b.Context(), feed, fastvuln.SourceSyncOptions{}); err != nil {
		b.Fatal(err)
	}
	snap, err := (&localdb.DB{Dir: db.Dir()}).Snapshot()
	if err != nil {
		b.Fatal(err)
	}
	var size int64
	err = filepath.WalkDir(snap.Directory(), func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		size += info.Size()
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		verify bool
	}{{"open-only", false}, {"hash-and-open", true}} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				if tc.verify {
					if err := fst.VerifyDir(snap.Directory()); err != nil {
						b.Fatal(err)
					}
				}
				e, err := snap.Engine(nil, nil)
				if err != nil {
					b.Fatal(err)
				}
				if err := e.Close(); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(size), "snapshot-B")
		})
	}
}

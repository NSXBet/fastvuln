package osvhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/osvhttp"
)

func TestParseModified_NoCursor(t *testing.T) {
	in := strings.NewReader(`2026-05-27T12:00:00Z,npm/GHSA-aaa
2026-05-27T11:00:00Z,npm/GHSA-bbb
2026-05-27T10:00:00Z,npm/GHSA-ccc
`)
	rows, newest, err := osvhttp.ParseModified(in, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !newest.Equal(ts(t, "2026-05-27T12:00:00Z")) {
		t.Fatalf("newest=%q", newest)
	}
	if len(rows) != 3 {
		t.Fatalf("rows=%d", len(rows))
	}
	want := []string{"GHSA-aaa", "GHSA-bbb", "GHSA-ccc"}
	for i, r := range rows {
		if r.ID != want[i] {
			t.Fatalf("row %d id=%q want %q", i, r.ID, want[i])
		}
	}
}

func TestParseModified_WithCursor(t *testing.T) {
	in := strings.NewReader(`2026-05-27T12:00:00Z,npm/GHSA-aaa
2026-05-27T11:00:00Z,npm/GHSA-bbb
2026-05-27T10:00:00Z,npm/GHSA-ccc
`)
	rows, newest, err := osvhttp.ParseModified(in, ts(t, "2026-05-27T11:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if !newest.Equal(ts(t, "2026-05-27T12:00:00Z")) {
		t.Fatalf("newest=%q", newest)
	}
	if len(rows) != 1 || rows[0].ID != "GHSA-aaa" {
		t.Fatalf("got rows=%v", rows)
	}
}

func TestDelta_EndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/npm/modified_id.csv", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("2026-05-27T12:00:00Z,npm/GHSA-aaa\n2026-05-27T11:00:00Z,npm/GHSA-bbb\n"))
	})
	mux.HandleFunc("/npm/GHSA-aaa.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"GHSA-aaa","affected":[{"package":{"ecosystem":"npm","name":"new-pkg-a"}}]}`))
	})
	mux.HandleFunc("/npm/GHSA-bbb.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"GHSA-bbb","affected":[{"package":{"ecosystem":"npm","name":"new-pkg-b"}}]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	s := &osvhttp.Source{BaseURL: srv.URL, Ecosystems: []string{"npm"}, MaxRetries: 1}
	ids, cursor, err := s.Delta(context.Background(), "npm", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !cursor.Equal(ts(t, "2026-05-27T12:00:00Z")) || len(ids) != 2 {
		t.Fatalf("cursor=%q ids=%v", cursor, ids)
	}
	es, err := s.FetchRecord(context.Background(), "npm", ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Key != "new-pkg-a" {
		t.Fatalf("unexpected entries: %v", es)
	}

	// Now an incremental call should return nothing.
	ids2, _, err := s.Delta(context.Background(), "npm", cursor)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids2) != 0 {
		t.Fatalf("expected no new ids, got %v", ids2)
	}
}

func ts(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// "…:00.5Z" sorts before "…:00Z" as a string; the old string comparison
// treated it as already seen and dropped it.
func TestParseModified_FractionalSecondsAfterCursor(t *testing.T) {
	in := strings.NewReader("2026-05-27T11:00:00.5Z,npm/GHSA-frac\n")
	rows, newest, err := osvhttp.ParseModified(in, ts(t, "2026-05-27T11:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != "GHSA-frac" {
		t.Fatalf("got rows=%v", rows)
	}
	if !newest.Equal(ts(t, "2026-05-27T11:00:00.5Z")) {
		t.Fatalf("newest=%v", newest)
	}
}

// Rows are filtered by time, not by position, so an out-of-order file can't
// hide a newer row behind an older one.
func TestParseModified_UnsortedFile(t *testing.T) {
	in := strings.NewReader("2026-05-27T10:00:00Z,npm/GHSA-old\n2026-05-27T12:00:00Z,npm/GHSA-new\n")
	rows, _, err := osvhttp.ParseModified(in, ts(t, "2026-05-27T11:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != "GHSA-new" {
		t.Fatalf("got rows=%v", rows)
	}
}

func TestParseModified_BadTimestampIsAnError(t *testing.T) {
	in := strings.NewReader("yesterday,npm/GHSA-x\n")
	if _, _, err := osvhttp.ParseModified(in, time.Time{}); err == nil {
		t.Fatal("want an error for an unparseable timestamp")
	}
}

// An empty export is an error, never "no changes": a run that read it as no
// changes would renew verified_at on a feed that stopped.
func TestParseModified_Empty(t *testing.T) {
	for _, body := range []string{"", "\n\n"} {
		if _, _, err := osvhttp.ParseModified(strings.NewReader(body), time.Time{}); !errors.Is(err, osvhttp.ErrEmptyModified) {
			t.Fatalf("%q: err %v, want ErrEmptyModified", body, err)
		}
	}
}

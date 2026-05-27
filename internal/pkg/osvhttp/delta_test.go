package osvhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NSXBet/fastvuln/internal/pkg/osvhttp"
)

func TestParseModified_NoCursor(t *testing.T) {
	in := strings.NewReader(`2026-05-27T12:00:00Z,npm/GHSA-aaa
2026-05-27T11:00:00Z,npm/GHSA-bbb
2026-05-27T10:00:00Z,npm/GHSA-ccc
`)
	rows, newest, err := osvhttp.ParseModified(in, "")
	if err != nil {
		t.Fatal(err)
	}
	if newest != "2026-05-27T12:00:00Z" {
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
	rows, newest, err := osvhttp.ParseModified(in, "2026-05-27T11:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if newest != "2026-05-27T12:00:00Z" {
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
	ids, cursor, err := s.Delta(context.Background(), "npm", "")
	if err != nil {
		t.Fatal(err)
	}
	if cursor != "2026-05-27T12:00:00Z" || len(ids) != 2 {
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

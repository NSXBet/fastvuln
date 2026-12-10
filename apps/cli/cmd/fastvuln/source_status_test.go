package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

func TestStatusOmitsUntrustedOrigin(t *testing.T) {
	root := sourceFixture(t)
	slot, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"/tmp/private-token/osv", "mirror.example/private-token/current:stable", "https://mirror.example/private-token/repo"} {
		if _, err := slot.Update(func(st *localdb.State) { st.Origin = origin }); err != nil {
			t.Fatal(err)
		}
		for _, jsonOut := range [][]string{nil, {"--json"}} {
			var out bytes.Buffer
			code := status(append([]string{"--cache-dir", root}, jsonOut...), &out, io.Discard)
			if code != 0 || strings.Contains(out.String(), "private-token") {
				t.Fatalf("status exit %d exposed origin %q: %s", code, origin, &out)
			}
		}
	}
	for _, origin := range []string{fastvuln.DefaultStream, fastvuln.OSVOrigin} {
		if got := statusOrigin(origin); got != origin {
			t.Fatalf("safe origin %q became %q", origin, got)
		}
	}
}

type delayedSourceWarning struct{ started, resumed chan struct{} }

func (w delayedSourceWarning) Write(b []byte) (int, error) {
	close(w.started)
	<-w.resumed
	return len(b), nil
}

func TestSourceStatusKeepsConcurrentRecovery(t *testing.T) {
	root := sourceFixture(t)
	var down atomic.Bool
	down.Store(true)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `[{"package_name":"evil","version":"1.0.0","reason":"MALWARE"}]`)
	}))
	t.Cleanup(origin.Close)
	aikidoConfig = func() fastvuln.Aikido { return fastvuln.Aikido{BaseURL: origin.URL} }
	db, err := openSources(root, "")
	if err != nil {
		t.Fatal(err)
	}
	warning := delayedSourceWarning{make(chan struct{}), make(chan struct{})}
	failed := make(chan *feedSync, 1)
	go func() { failed <- db.syncFeed(t.Context(), fastvuln.SyncOptions{}, warning) }()
	select {
	case <-warning.started:
	case <-time.After(5 * time.Second):
		close(warning.resumed)
		t.Fatal("optional warning did not arrive")
	}
	down.Store(false)
	recovered := db.syncFeed(t.Context(), fastvuln.SyncOptions{}, io.Discard)
	close(warning.resumed)
	if first := <-failed; first.ErrorCode != "http_5xx" || recovered.Outcome != "installed" {
		t.Fatalf("failed sync = %+v, recovery = %+v", first, recovered)
	}
	ss := db.sourceStatuses(nil, localdb.ErrMissing, time.Now(), time.Hour)
	if ss[1].State != "fresh" || ss[1].LastErrorCode != "" {
		t.Fatalf("late warning overwrote successful sync: %+v", ss[1])
	}
}

func TestSourceStatusWithoutMetrics(t *testing.T) {
	root := sourceFixture(t)
	const secret = "/private/credential-bearing-error"
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, secret, http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	aikidoConfig = func() fastvuln.Aikido { return fastvuln.Aikido{BaseURL: down.URL + secret} }
	slot, err := localdb.Open(root, fastvuln.DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slot.Update(func(st *localdb.State) {
		st.Origin = "someone:private-password@example.test/repo:current"
		st.FailedAt, st.LastError = time.Now(), "open "+filepath.Join(root, secret)+": failed"
	}); err != nil {
		t.Fatal(err)
	}
	if code := syncCommand([]string{"--cache-dir", root, "--oci", down.URL + "/osv/repo:current", "--trigger", "timer"}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("OSV failure should still fail timer sync; exit %d", code)
	}
	for _, cmd := range []struct {
		name string
		run  func([]string, io.Writer, io.Writer) int
	}{
		{"status", status},
		{"stats", stats},
	} {
		t.Run(cmd.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := cmd.run([]string{"--cache-dir", root, "--json"}, &out, &errOut); code != 0 {
				t.Fatalf("exit %d: %s", code, &errOut)
			}
			var got struct {
				Sources []struct {
					Name          string
					State         string
					AgeSeconds    *int64     `json:"age_seconds"`
					LastSync      *time.Time `json:"last_sync"`
					LastErrorCode string     `json:"last_error_code"`
				}
			}
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Sources) != 2 || got.Sources[0].Name != "osv" || got.Sources[1].Name != "aikido" ||
				got.Sources[0].AgeSeconds == nil || got.Sources[1].AgeSeconds != nil {
				t.Fatalf("wrong source list: %s", &out)
			}
			for _, src := range got.Sources {
				if src.LastSync == nil || src.LastErrorCode != "http_5xx" {
					t.Fatalf("missing source attempt or class: %s", &out)
				}
			}
			if strings.Contains(out.String(), secret) || strings.Contains(out.String(), down.URL) ||
				strings.Contains(out.String(), "private-password") {
				t.Fatalf("raw failure leaked: %s", &out)
			}
			out.Reset()
			if code := cmd.run([]string{"--cache-dir", root}, &out, &errOut); code != 0 {
				t.Fatalf("exit %d: %s", code, &errOut)
			}
			for _, name := range []string{"osv:", "aikido:"} {
				var line string
				for _, l := range strings.Split(out.String(), "\n") {
					if strings.HasPrefix(l, name) {
						line = l
					}
				}
				if !strings.Contains(line, "age") || !strings.Contains(line, "last sync") ||
					!strings.Contains(line, "http_5xx") || strings.Contains(out.String(), secret) ||
					strings.Contains(out.String(), "private-password") {
					t.Fatalf("missing safe source diagnostics: %s", &out)
				}
			}
		})
	}
}

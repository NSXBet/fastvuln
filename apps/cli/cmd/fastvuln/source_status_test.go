package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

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
			args := []string{"--cache-dir", root}
			if code := cmd.run(append(args, "--json"), &out, &errOut); code != 0 {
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
			if code := cmd.run(args, &out, &errOut); code != 0 {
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

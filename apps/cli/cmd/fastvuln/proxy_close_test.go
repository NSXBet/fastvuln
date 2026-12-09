package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

// A redirect from a path the proxy did not judge to a host it does not
// intercept goes through, and is said once the tool has exited.
func TestWrapBehindProxySaysWhatItDidNotCheck(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "elsewhere "+r.URL.Path)
	}))
	t.Cleanup(elsewhere.Close)
	f.mu.Lock()
	f.moved = elsewhere.URL
	f.mu.Unlock()
	code, stdout, stderr := f.npx("/moved/evil/-/evil-1.0.0", "/moved/evil/-/evil-1.0.0")
	if code != 0 || strings.Count(stdout, "200 elsewhere /evil/-/evil-1.0.0") != 2 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	want := "fastvuln: not checked: " + f.url + "/moved/evil/-/evil-1.0.0 redirects to " + strings.TrimPrefix(elsewhere.URL, "https://") + ", which the install proxy does not intercept\n"
	if stderr != want {
		t.Errorf("stderr:\n%s\nwant (once, without the query):\n%s", stderr, want)
	}
}

func TestWrapBehindProxyRefusesJudgedRedirect(t *testing.T) {
	f := newProxyFixture(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	var fetched atomic.Bool
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched.Store(true)
		_, _ = io.WriteString(w, "should not be fetched")
	}))
	t.Cleanup(elsewhere.Close)
	f.mu.Lock()
	f.moved = elsewhere.URL
	f.mu.Unlock()
	code, stdout, stderr := f.npx("/moved/lodash/-/lodash-4.17.21.tgz")
	if code != fastvuln.ExitNoAnswer || !strings.Contains(stdout, "403 ") || !strings.Contains(stderr, "refusing redirect") || strings.Contains(stderr, "signature") || fetched.Load() {
		t.Fatalf("exit %d, stdout %q, stderr %q, destination fetched %v", code, stdout, stderr, fetched.Load())
	}
}

// The database is not closed under a decision: close waits for the answers
// being read, and an answer asked for afterwards is an error. Run with
// -race.
func TestInstallDBCloseWaitsForAnswers(t *testing.T) {
	wrapEnv(t, cacheRoot(t, time.Now().Add(-time.Hour)))
	var stderr bytes.Buffer
	db := newInstallDB(&cmdLog{}, &stderr)
	queries := []fastvuln.Query{{Ecosystem: "npm", Name: "evil", Version: "1.0.0"}}
	if _, err := db.answer(queries); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var answered, refused atomic.Int32
	stop := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rep, err := db.answer(queries)
				switch {
				case err == nil && rep.Summary.Malware == 1:
					answered.Add(1)
				case errors.Is(err, errInstallDBClosed):
					refused.Add(1)
				default:
					t.Errorf("answer = %+v, %v", rep, err)
					return
				}
			}
		}()
	}
	for answered.Load() < 100 {
		time.Sleep(time.Millisecond)
	}
	db.close()
	for refused.Load() < 100 {
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()
	db.close() // twice is fine
}

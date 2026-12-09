package osvhttp_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/osvhttp"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/source"
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

func makeZip(t *testing.T, ecosystem string, names []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, n := range names {
		body := []byte(`{"id":"GHSA-` + n + `","affected":[{"package":{"ecosystem":"` + ecosystem + `","name":"` + n + `"}}]}`)
		w, err := zw.Create("rec-" + n + ".json")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(body)
		_ = i
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func crcHeader(body []byte) string {
	sum := crc32.Checksum(body, crcTable)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], sum)
	return "crc32c=" + base64.StdEncoding.EncodeToString(b[:])
}

func newServer(t *testing.T, shards map[string][]string, opts ...func(*serverOpts)) (*httptest.Server, *int32) {
	t.Helper()
	o := serverOpts{}
	for _, f := range opts {
		f(&o)
	}
	var calls int32
	mux := http.NewServeMux()
	for shard, names := range shards {
		shard, names := shard, names
		mux.HandleFunc("/"+shard+"/all.zip", func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			if o.failOnce && atomic.LoadInt32(&calls) == 1 {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			body := makeZip(t, shard, names)
			if o.corrupt {
				body[len(body)-1] ^= 0xFF
				// But announce correct CRC of *uncorrupted* bytes — so we get a mismatch.
				good := makeZip(t, shard, names)
				w.Header().Set("x-goog-hash", crcHeader(good))
			} else {
				w.Header().Set("x-goog-hash", crcHeader(body))
			}
			_, _ = w.Write(body)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &calls
}

type serverOpts struct {
	failOnce bool
	corrupt  bool
}

func TestFetch_Success(t *testing.T) {
	srv, _ := newServer(t, map[string][]string{
		"npm":  {"lodash", "minimist"},
		"PyPI": {"requests"},
	})
	s := &osvhttp.Source{
		BaseURL:    srv.URL,
		Ecosystems: []string{"npm", "PyPI"},
	}
	got := map[string]map[string]struct{}{}
	err := s.Fetch(context.Background(), []string{"npm", "PyPI"}, func(e source.Entry) error {
		if got[e.Shard] == nil {
			got[e.Shard] = make(map[string]struct{})
		}
		got[e.Shard][e.Key] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ shard, key string }{
		{"npm", "lodash"}, {"npm", "minimist"}, {"PyPI", "requests"},
	} {
		if _, ok := got[want.shard][want.key]; !ok {
			t.Fatalf("missing %s/%s; got=%v", want.shard, want.key, got)
		}
	}
}

func TestFetch_RetryOn5xx(t *testing.T) {
	srv, calls := newServer(t, map[string][]string{"npm": {"a"}}, func(o *serverOpts) { o.failOnce = true })
	s := &osvhttp.Source{
		BaseURL:    srv.URL,
		Ecosystems: []string{"npm"},
		MaxRetries: 3,
	}
	var n int
	err := s.Fetch(context.Background(), []string{"npm"}, func(source.Entry) error { n++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected 1 entry, got %d", n)
	}
	if atomic.LoadInt32(calls) < 2 {
		t.Fatalf("expected retry; calls=%d", *calls)
	}
}

func TestFetch_CRCMismatch(t *testing.T) {
	srv, _ := newServer(t, map[string][]string{"npm": {"a"}}, func(o *serverOpts) { o.corrupt = true })
	s := &osvhttp.Source{
		BaseURL:    srv.URL,
		Ecosystems: []string{"npm"},
		MaxRetries: 1,
	}
	err := s.Fetch(context.Background(), []string{"npm"}, func(source.Entry) error { return nil })
	if !errors.Is(err, osvhttp.ErrCRCMismatch) {
		t.Fatalf("expected ErrCRCMismatch, got %v", err)
	}
}

func TestFetch_MirrorFallback(t *testing.T) {
	// Primary always 500.
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(primary.Close)

	mirror, _ := newServer(t, map[string][]string{"npm": {"x"}})

	s := &osvhttp.Source{
		BaseURL:    primary.URL,
		MirrorURL:  mirror.URL,
		Ecosystems: []string{"npm"},
		MaxRetries: 2,
	}
	var n int
	err := s.Fetch(context.Background(), []string{"npm"}, func(source.Entry) error { n++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected 1 entry via mirror, got %d", n)
	}
}

func TestFetch_RespectsContextCancel(t *testing.T) {
	// Server that hangs.
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	s := &osvhttp.Source{
		BaseURL:    srv.URL,
		Ecosystems: []string{"npm"},
		MaxRetries: 1,
		HTTPClient: &http.Client{Timeout: 200 * time.Millisecond},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := s.Fetch(ctx, []string{"npm"}, func(source.Entry) error { return nil })
	if err == nil {
		t.Fatalf("expected error on canceled context")
	}
	_ = strings.ToLower(err.Error())
}

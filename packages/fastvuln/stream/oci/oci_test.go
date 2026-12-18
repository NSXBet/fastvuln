package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/streamtest"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// fakeRegistry speaks the subset of the OCI distribution API the backend uses,
// with GHCR-style auth: a bearer token from /token, anonymous for pulls,
// credentials required for pushes.
type fakeRegistry struct {
	mu        sync.Mutex
	blobs     map[string][]byte // digest → bytes
	manifests map[string][]byte // digest → bytes
	tags      map[string]string // repo:tag → digest
	uploads   int
	// served lists the digest of every blob a GET returned, in order.
	served []string
	// noHeadDigest drops Docker-Content-Digest from HEAD, as some registries do.
	noHeadDigest bool
	// privatePull refuses anonymous pull tokens, as GHCR does for a private package.
	privatePull bool
	srv         *httptest.Server
}

const (
	user, pass = "ci", "secret"
	pullToken  = "anon-pull"
	pushToken  = "push-token"
)

func newFakeRegistry(t *testing.T) *fakeRegistry {
	r := &fakeRegistry{blobs: map[string][]byte{}, manifests: map[string][]byte{}, tags: map[string]string{}}
	r.srv = httptest.NewServer(r)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRegistry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/token" {
		r.token(w, req)
		return
	}
	rest, ok := strings.CutPrefix(req.URL.Path, "/v2/")
	if !ok {
		http.NotFound(w, req)
		return
	}
	var repo, kind, ref string
	for _, k := range []string{"/manifests/", "/blobs/uploads/", "/blobs/"} {
		if i := strings.Index(rest, k); i >= 0 {
			repo, kind, ref = rest[:i], strings.Trim(k, "/"), rest[i+len(k):]
			break
		}
	}
	write := req.Method == http.MethodPut || req.Method == http.MethodPost
	if !r.authorized(req, write) {
		scope := "repository:" + repo + ":pull"
		if write {
			scope += ",push"
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="fake",scope="%s"`, r.srv.URL, scope))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case kind == "manifests" && (req.Method == http.MethodGet || req.Method == http.MethodHead):
		d := ref
		if !strings.HasPrefix(ref, "sha256:") {
			d = r.tags[repo+":"+ref]
		}
		m, ok := r.manifests[d]
		if !ok {
			http.Error(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`, http.StatusNotFound)
			return
		}
		if !(r.noHeadDigest && req.Method == http.MethodHead) {
			w.Header().Set("Docker-Content-Digest", d)
		}
		w.Header().Set("Content-Type", ManifestMediaType)
		_, _ = w.Write(m)
	case kind == "manifests" && req.Method == http.MethodPut:
		var m manifest
		if err := json.Unmarshal(body, &m); err != nil {
			http.Error(w, "bad manifest", http.StatusBadRequest)
			return
		}
		for _, d := range append([]descriptor{m.Config}, m.Layers...) {
			if _, ok := r.blobs[d.Digest]; !ok {
				http.Error(w, `{"errors":[{"code":"MANIFEST_BLOB_UNKNOWN"}]}`, http.StatusBadRequest)
				return
			}
		}
		d := digestOf(body)
		r.manifests[d] = body
		r.tags[repo+":"+ref] = d
		w.Header().Set("Docker-Content-Digest", d)
		w.WriteHeader(http.StatusCreated)
	case kind == "blobs" && (req.Method == http.MethodGet || req.Method == http.MethodHead):
		b, ok := r.blobs[ref]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if req.Method == http.MethodGet {
			r.served = append(r.served, ref)
		}
		_, _ = w.Write(b)
	case kind == "blobs/uploads" && req.Method == http.MethodPost:
		r.uploads++
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/u%d?state=x", repo, r.uploads))
		w.WriteHeader(http.StatusAccepted)
	case kind == "blobs/uploads" && req.Method == http.MethodPut:
		d := req.URL.Query().Get("digest")
		if req.URL.Query().Get("state") != "x" || digestOf(body) != d {
			http.Error(w, `{"errors":[{"code":"DIGEST_INVALID"}]}`, http.StatusBadRequest)
			return
		}
		r.blobs[d] = body
		w.WriteHeader(http.StatusCreated)
	default:
		http.Error(w, "unsupported", http.StatusMethodNotAllowed)
	}
}

func (r *fakeRegistry) authorized(req *http.Request, write bool) bool {
	switch req.Header.Get("Authorization") {
	case "Bearer " + pushToken:
		return true
	case "Bearer " + pullToken:
		return !write
	}
	return false
}

func (r *fakeRegistry) token(w http.ResponseWriter, req *http.Request) {
	scope := req.URL.Query().Get("scope")
	u, p, hasCreds := req.BasicAuth()
	tok := pullToken
	if r.privatePull && (!hasCreds || u != user || p != pass) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if strings.HasSuffix(scope, ",push") {
		if !hasCreds || u != user || p != pass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tok = pushToken
	}
	fmt.Fprintf(w, `{"token":%q}`, tok)
}

func (r *fakeRegistry) backend(repo string) *Backend {
	b, err := Parse(r.srv.URL + "/" + repo + ":current")
	if err != nil {
		panic(err)
	}
	b.Username, b.Password = user, pass
	return b
}

func TestConformance(t *testing.T) {
	r := newFakeRegistry(t)
	n := 0
	streamtest.Run(t, func(*testing.T) stream.Backend {
		n++
		return r.backend(fmt.Sprintf("nsxbet/stream%d", n))
	})
}

func TestConformanceWithoutDigestOnHead(t *testing.T) {
	r := newFakeRegistry(t)
	r.noHeadDigest = true
	n := 0
	streamtest.Run(t, func(*testing.T) stream.Backend {
		n++
		return r.backend(fmt.Sprintf("nsxbet/stream%d", n))
	})
}

// A public stream: an anonymous consumer reads what an authenticated
// publisher wrote, and cannot write.
func TestAnonymousConsumer(t *testing.T) {
	ctx := context.Background()
	r := newFakeRegistry(t)
	pub := New(r.backend("nsxbet/fastvuln-bundle"))
	b := streamtest.Bundle(t, "lodash", streamtest.T0)
	p, err := pub.Publish(ctx, b, stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	anon := r.backend("nsxbet/fastvuln-bundle")
	anon.Username, anon.Password = "", ""
	got, body, err := New(anon).Download(ctx)
	if err != nil || got.Sha256 != p.Sha256 || len(body) != len(b) {
		t.Fatalf("anonymous Download = %+v, %d bytes, %v", got, len(body), err)
	}
	if _, err := New(anon).Verified(ctx, p.Sha256); err == nil {
		t.Fatal("anonymous client wrote the pointer")
	}
}

// A private stream: the anonymous token is refused, so the backend asks
// Credentials once and pulls with the first candidate the registry takes.
func TestPrivatePullAsksCredentials(t *testing.T) {
	ctx := context.Background()
	r := newFakeRegistry(t)
	p, err := New(r.backend("nsxbet/fastvuln-bundle")).Publish(ctx, streamtest.Bundle(t, "lodash", streamtest.T0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r.privatePull = true

	anon := r.backend("nsxbet/fastvuln-bundle")
	anon.Username, anon.Password = "", ""
	if _, _, err := New(anon).Download(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("without Credentials: err = %v, want ErrUnauthorized", err)
	}

	asked := 0
	be := r.backend("nsxbet/fastvuln-bundle")
	be.Username, be.Password = "", ""
	be.Credentials = func(context.Context) []Credential {
		asked++
		return []Credential{{"x", "no-read-access"}, {user, pass}}
	}
	got, _, err := New(be).Download(ctx)
	if err != nil || got.Sha256 != p.Sha256 {
		t.Fatalf("with Credentials: Download = %+v, %v", got, err)
	}
	if asked != 1 {
		t.Fatalf("Credentials asked %d times, want 1", asked)
	}
}

// A delta tick through the registry, counted in HTTP requests: the publisher
// uploads, and a machine that holds the previous database downloads, the
// pointer and the two files that changed. Every other layer stays where it is.
func TestDeltaThroughTheRegistry(t *testing.T) {
	ctx := context.Background()
	r := newFakeRegistry(t)
	pub := New(r.backend("nsxbet/fastvuln-bundle"))
	anon := r.backend("nsxbet/fastvuln-bundle")
	anon.Username, anon.Password = "", ""
	consumer := New(anon)
	db, err := localdb.Open(t.TempDir(), "osv")
	if err != nil {
		t.Fatal(err)
	}
	// sync installs the live bundle as fastvuln.DB.Sync does, and returns the
	// digests of the blobs the registry served for it.
	sync := func() []string {
		t.Helper()
		r.mu.Lock()
		r.served = nil
		r.mu.Unlock()
		p, _, err := consumer.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rd, err := consumer.Reader(p)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := rd.Manifest(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.InstallFiles(localdb.Files{
			Manifest: manifest,
			Fetch:    func(path string, w io.Writer) error { return rd.File(ctx, path, w) },
		}, localdb.State{Origin: anon.String()}); err != nil {
			t.Fatal(err)
		}
		if err := db.Verify(); err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return append([]string(nil), r.served...)
	}
	// digests are the pointer's config blob and the blobs of paths, the
	// order a sync asks for them.
	digests := func(p *stream.Pointer, paths ...string) []string {
		t.Helper()
		m, err := anon.getManifest(ctx, r.tags["nsxbet/fastvuln-bundle:current"])
		if err != nil {
			t.Fatal(err)
		}
		out := []string{m.Config.Digest}
		for _, path := range paths {
			for _, f := range p.Files {
				if f.Path == path {
					out = append(out, "sha256:"+f.Blob.Sha256)
				}
			}
		}
		if len(out) != 1+len(paths) {
			t.Fatalf("pointer lacks a blob for one of %v", paths)
		}
		return out
	}

	base := streamtest.Bundle(t, "lodash", streamtest.T0)
	p1, err := pub.Publish(ctx, base, stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Cold: the pointer and every stored file (the delta layer is empty).
	cold := digests(p1, "manifest.json", "npm/fst.bin", "npm/ranges.bin", "npm/versions.dict", "npm/advisories.dict", "npm/advisories.meta")
	if got := sync(); !reflect.DeepEqual(got, cold) {
		t.Fatalf("cold sync fetched %v, want %v", got, cold)
	}
	if r.uploads != len(cold) {
		t.Fatalf("first publish uploaded %d blobs, want %d", r.uploads, len(cold))
	}

	uploads := r.uploads
	p2, err := pub.Publish(ctx, streamtest.Delta(t, base, "left-pad", streamtest.T0.Add(time.Minute)), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.uploads - uploads; got != 3 {
		t.Fatalf("delta publish uploaded %d blobs, want 3 (config, manifest.json, secondary.bin)", got)
	}
	delta := digests(p2, "manifest.json", "npm/secondary.bin")
	if got := sync(); !reflect.DeepEqual(got, delta) {
		t.Fatalf("sync after a delta fetched %v, want %v", got, delta)
	}
	e, _, err := db.Engine(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.Check("npm", "left-pad", "1.5.0") != vulndb.VerdictVulnerable || e.Check("npm", "lodash", "1.5.0") != vulndb.VerdictVulnerable {
		t.Fatal("the database after the delta does not answer with the base and the delta")
	}
}

// Verified re-pushes only the small config and manifest, never the bundle.
func TestVerifiedDoesNotReuploadTheBundle(t *testing.T) {
	ctx := context.Background()
	r := newFakeRegistry(t)
	st := New(r.backend("nsxbet/fastvuln-bundle"))
	p, err := st.Publish(ctx, streamtest.Bundle(t, "lodash", streamtest.T0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	before := r.uploads // the bundle's files + config
	if _, err := st.Verified(ctx, p.Sha256); err != nil {
		t.Fatal(err)
	}
	if r.uploads != before+1 {
		t.Fatalf("Verified uploaded %d blobs, want 1 (the new config)", r.uploads-before)
	}
}

// The manifest GHCR shows and links to the repository.
func TestManifestShape(t *testing.T) {
	ctx := context.Background()
	r := newFakeRegistry(t)
	be := r.backend("nsxbet/fastvuln-bundle")
	be.Source = "https://github.com/NSXBet/fastvuln"
	p, err := New(be).Publish(ctx, streamtest.Bundle(t, "lodash", streamtest.T0), stream.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m, err := be.getManifest(ctx, r.tags["nsxbet/fastvuln-bundle:current"])
	if err != nil {
		t.Fatal(err)
	}
	if m.Config.MediaType != PointerMediaType || m.Annotations["org.opencontainers.image.source"] != be.Source {
		t.Fatalf("manifest = %+v", m)
	}
	// One layer per stored file, in bundle order, named by its path; the
	// empty delta layer has no blob and no layer.
	want := make([]descriptor, 0, len(p.Files))
	for _, f := range p.Files {
		if f.Blob == nil {
			if f.Path != "npm/secondary.bin" {
				t.Fatalf("%s has no blob", f.Path)
			}
			continue
		}
		want = append(want, descriptor{
			MediaType:   "application/vnd.nsxbet.fastvuln.file.v1+zstd",
			Digest:      "sha256:" + f.Blob.Sha256,
			Size:        f.Blob.Size,
			Annotations: map[string]string{"org.opencontainers.image.title": f.Path},
		})
	}
	if len(want) != 6 || !reflect.DeepEqual(m.Layers, want) {
		t.Fatalf("layers = %+v, want %+v", m.Layers, want)
	}
}

func TestNotAFastvulnStream(t *testing.T) {
	ctx := context.Background()
	r := newFakeRegistry(t)
	be := r.backend("nsxbet/other")
	cfg := []byte(`{}`)
	r.blobs[digestOf(cfg)] = cfg
	m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":2},"layers":[]}`, ManifestMediaType, digestOf(cfg))
	r.manifests[digestOf([]byte(m))] = []byte(m)
	r.tags["nsxbet/other:current"] = digestOf([]byte(m))
	if _, _, err := New(be).Current(ctx); err == nil || !strings.Contains(err.Error(), "not a fastvuln pointer") {
		t.Fatalf("err = %v, want a refusal of a foreign image", err)
	}
}

func TestPushWithoutCredentialsFails(t *testing.T) {
	r := newFakeRegistry(t)
	be := r.backend("nsxbet/fastvuln-bundle")
	be.Username, be.Password = "", ""
	_, err := New(be).Publish(context.Background(), streamtest.Bundle(t, "lodash", streamtest.T0), stream.PublishOptions{})
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v, want ErrUnauthorized", err)
	}
}

// A registry that keeps throttling: the error carries the status for
// errors.As, and 401/403 match ErrUnauthorized.
func TestStatusError(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusForbidden, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte("nope"))
		}))
		b := &Backend{Registry: srv.URL, Repository: "a/b", Tag: "current"}
		b.sleep = func(context.Context, time.Duration) error { return nil }
		_, _, err := New(b).Current(context.Background())
		srv.Close()
		var se *StatusError
		if !errors.As(err, &se) || se.Code != code {
			t.Fatalf("%d: err = %v, want a StatusError", code, err)
		}
		if errors.Is(err, ErrUnauthorized) != (code == http.StatusForbidden) {
			t.Fatalf("%d: errors.Is(ErrUnauthorized) wrong for %v", code, err)
		}
	}
}

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		ref, registry, repo, tag string
	}{
		{"ghcr.io/nsxbet/fastvuln-bundle", "https://ghcr.io", "nsxbet/fastvuln-bundle", "current"},
		{"ghcr.io/nsxbet/fastvuln-bundle:v3", "https://ghcr.io", "nsxbet/fastvuln-bundle", "v3"},
		{"http://127.0.0.1:5000/it/x:current", "http://127.0.0.1:5000", "it/x", "current"},
		{"localhost:5000/a/b", "https://localhost:5000", "a/b", "current"},
	} {
		b, err := Parse(tc.ref)
		if err != nil || b.Registry != tc.registry || b.Repository != tc.repo || b.Tag != tc.tag {
			t.Errorf("Parse(%q) = %+v, %v", tc.ref, b, err)
		}
	}
	for _, bad := range []string{"", "ghcr.io", "ghcr.io/", "ftp://x/y", "ghcr.io/NSXBet/x", "ghcr.io/a/b:", "ghcr.io/a@sha256:x"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	scheme, p := parseChallenge(`Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:a/b:pull,push"`)
	if scheme != "Bearer" || p["realm"] != "https://ghcr.io/token" || p["service"] != "ghcr.io" || p["scope"] != "repository:a/b:pull,push" {
		t.Fatalf("got %q %v", scheme, p)
	}
	scheme, p = parseChallenge(`Basic realm=Registry`)
	if scheme != "Basic" || p["realm"] != "Registry" {
		t.Fatalf("got %q %v", scheme, p)
	}
}

func TestThrottleBackoff(t *testing.T) {
	for _, tc := range []struct {
		name       string
		throttled  int // responses before a 200
		retryAfter string
		wantStatus int
		wantWaits  []time.Duration
	}{
		{"retry-after honoured", 2, "2", 200, []time.Duration{2 * time.Second, 2 * time.Second}},
		{"exponential without retry-after", 1, "", 200, []time.Duration{time.Second}},
		{"capped", 1, "999", 200, []time.Duration{maxThrottleWait}},
		{"gives up", 10, "", http.StatusTooManyRequests, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				if calls <= tc.throttled {
					if tc.retryAfter != "" {
						w.Header().Set("Retry-After", tc.retryAfter)
					}
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			var waits []time.Duration
			b := &Backend{Registry: srv.URL, Repository: "a/b", Tag: "current"}
			b.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
			resp, err := b.do(context.Background(), http.MethodHead, srv.URL+"/v2/", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			drain(resp)
			if resp.StatusCode != tc.wantStatus || !reflect.DeepEqual(waits, tc.wantWaits) {
				t.Fatalf("status %d waits %v, want %d %v", resp.StatusCode, waits, tc.wantStatus, tc.wantWaits)
			}
		})
	}
	// A cancelled context stops the wait.
	b := &Backend{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.wait(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait on a cancelled context: %v", err)
	}
}

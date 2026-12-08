package ocistore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/NSXBet/fastvuln/internal/bundlestore"
	"github.com/NSXBet/fastvuln/internal/bundlestore/backendtest"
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
	// noHeadDigest drops Docker-Content-Digest from HEAD, as some registries do.
	noHeadDigest bool
	srv          *httptest.Server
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
	backendtest.Run(t, func(*testing.T) bundlestore.Backend {
		n++
		return r.backend(fmt.Sprintf("nsxbet/stream%d", n))
	})
}

func TestConformanceWithoutDigestOnHead(t *testing.T) {
	r := newFakeRegistry(t)
	r.noHeadDigest = true
	n := 0
	backendtest.Run(t, func(*testing.T) bundlestore.Backend {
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
	b := backendtest.Bundle(t, "lodash", backendtest.T0)
	p, err := pub.Publish(ctx, b, bundlestore.PublishOptions{})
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

// Verified re-pushes only the small config and manifest, never the bundle.
func TestVerifiedDoesNotReuploadTheBundle(t *testing.T) {
	ctx := context.Background()
	r := newFakeRegistry(t)
	st := New(r.backend("nsxbet/fastvuln-bundle"))
	p, err := st.Publish(ctx, backendtest.Bundle(t, "lodash", backendtest.T0), bundlestore.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	before := r.uploads // bundle + config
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
	p, err := New(be).Publish(ctx, backendtest.Bundle(t, "lodash", backendtest.T0), bundlestore.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m, err := be.getManifest(ctx, r.tags["nsxbet/fastvuln-bundle:current"])
	if err != nil {
		t.Fatal(err)
	}
	if m.Config.MediaType != PointerMediaType || len(m.Layers) != 1 || m.Layers[0].MediaType != BundleMediaType ||
		m.Layers[0].Digest != "sha256:"+p.Sha256 || m.Layers[0].Size != p.Size || p.Key != m.Layers[0].Digest ||
		m.Annotations["org.opencontainers.image.source"] != be.Source {
		t.Fatalf("manifest = %+v, pointer = %+v", m, p)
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
	_, err := New(be).Publish(context.Background(), backendtest.Bundle(t, "lodash", backendtest.T0), bundlestore.PublishOptions{})
	if err == nil || errors.Is(err, bundlestore.ErrConcurrentPublish) {
		t.Fatalf("err = %v, want an auth failure", err)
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

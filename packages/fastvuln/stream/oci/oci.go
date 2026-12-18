// Package oci is the OCI-registry stream.Backend: a bundle stream is
// one repository tag (GHCR: ghcr.io/<owner>/<name>:current), so a public
// stream needs no infrastructure and no credentials to read.
//
// The tag names an OCI image manifest whose
//
//	config   is the stream.Pointer (media type PointerMediaType)
//	layers   are the files of the bundle, one each, compressed (media type
//	         FileMediaType); a layer's digest is the sha256 of its blob and
//	         its title annotation the file's path
//
// so the pointer's version is the manifest digest, a conditional read is one
// HEAD of the tag, and files are content-addressed blobs the registry never
// overwrites and stores once. A publish uploads the blobs the registry does
// not have yet, which after a delta is the manifest and one file per shard
// that changed; a no-op publisher run (Verified) pushes a new small config
// and manifest. The pointer, not the layer list, is what a consumer reads:
// the layers are there for the registry, which keeps the blobs a tagged
// manifest references.
//
// Registries have no conditional manifest write. PutPointer re-reads the tag
// just before writing and refuses if it moved, which catches every race but
// one inside that window; the workflows' shared concurrency group is what
// keeps two publishers out of it. The registry protocol subset used here is
// small (blob HEAD/GET/upload, manifest HEAD/GET/PUT, token auth), so it is
// spoken directly rather than through a client library.
package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

// Media types of the stream's manifest. The pointer's media type did not
// change with its format: a build that reads only an older format still
// reaches the pointer, and reports its format_version as too new.
const (
	ManifestMediaType = "application/vnd.oci.image.manifest.v1+json"
	PointerMediaType  = "application/vnd.nsxbet.fastvuln.pointer.v1+json"
	// FileMediaType is completed by the blob's encoding: "…file.v1+zstd".
	FileMediaType = "application/vnd.nsxbet.fastvuln.file.v1+"
)

// Backend is one bundle stream: a tag in a registry repository.
type Backend struct {
	// Registry is the registry's base URL, e.g. "https://ghcr.io" or
	// "http://127.0.0.1:5000".
	Registry string
	// Repository is the repository path, e.g. "nsxbet/fastvuln-bundle".
	Repository string
	// Tag is the stream's tag, e.g. "current".
	Tag string
	// Username and Password authenticate pushes and private pulls (GHCR: the
	// actor and a GITHUB_TOKEN with packages:write). Empty = anonymous.
	Username, Password string
	// Credentials, if set and Username and Password are empty, is asked once
	// for candidates when the registry refuses an anonymous token: a private
	// stream then needs no setup when the caller can find one. They are tried
	// in order until the registry takes one. None keeps the request anonymous.
	Credentials func(ctx context.Context) []Credential
	// Source, if set, is written as the manifest's
	// org.opencontainers.image.source annotation, which links a GHCR package
	// to its repository.
	Source string
	// Client is the HTTP client; nil means http.DefaultClient.
	Client *http.Client

	mu    sync.Mutex
	auth  string                                           // Authorization header value from the last challenge
	asked bool                                             // Credentials was called; its answer is in found
	found []Credential                                     // what Credentials gave, the one the registry took first
	sleep func(ctx context.Context, d time.Duration) error // throttle backoff; nil = real timer (tests replace it)
}

var _ stream.Backend = (*Backend)(nil)

// Credential is a username and password for a registry.
type Credential struct{ Username, Password string }

// Parse reads a reference like "ghcr.io/nsxbet/fastvuln-bundle:current". A
// registry without a scheme is https; "http://127.0.0.1:5000/x/y:t" is plain
// http (a local registry). The tag defaults to "current".
func Parse(ref string) (*Backend, error) {
	scheme := "https"
	if s, rest, ok := strings.Cut(ref, "://"); ok {
		if s != "http" && s != "https" {
			return nil, fmt.Errorf("oci: %q: scheme must be http or https", ref)
		}
		scheme, ref = s, rest
	}
	host, path, ok := strings.Cut(ref, "/")
	if !ok || host == "" || path == "" {
		return nil, fmt.Errorf("oci: %q: want registry/repository[:tag]", ref)
	}
	tag := "current"
	if i := strings.LastIndex(path, ":"); i >= 0 {
		path, tag = path[:i], path[i+1:]
	}
	if path == "" || tag == "" || strings.Contains(path, "@") || path != strings.ToLower(path) {
		return nil, fmt.Errorf("oci: %q: want a lowercase repository and a tag", ref)
	}
	return &Backend{Registry: scheme + "://" + host, Repository: path, Tag: tag}, nil
}

// New returns a store over one registry stream.
func New(b *Backend) *stream.Store { return &stream.Store{Backend: b} }

func (b *Backend) String() string {
	return strings.TrimPrefix(strings.TrimPrefix(b.Registry, "https://"), "http://") + "/" + b.Repository + ":" + b.Tag
}

func (b *Backend) url(kind, ref string) string {
	return b.Registry + "/v2/" + b.Repository + "/" + kind + "/" + ref
}

// ---- stream.Backend ----

// GetPointer implements stream.Backend; the version is the manifest digest.
func (b *Backend) GetPointer(ctx context.Context, ifNoneMatch string) ([]byte, string, error) {
	digest, err := b.tagDigest(ctx)
	if err != nil {
		return nil, "", err
	}
	if digest == "" {
		return nil, "", stream.ErrNoPointer
	}
	if digest == ifNoneMatch {
		return nil, "", stream.ErrNotModified
	}
	// By digest, not by tag: the tag may move between the HEAD and this GET,
	// and the version returned must describe the bytes returned.
	m, err := b.getManifest(ctx, digest)
	if err != nil {
		return nil, "", err
	}
	if m.Config.MediaType != PointerMediaType {
		return nil, "", fmt.Errorf("oci: %s: config is %q, not a fastvuln pointer", b, m.Config.MediaType)
	}
	body, err := b.getBlob(ctx, m.Config.Digest, 1<<20)
	if err != nil {
		return nil, "", err
	}
	return body, digest, nil
}

// PutPointer implements stream.Backend.
func (b *Backend) PutPointer(ctx context.Context, body []byte, p *stream.Pointer, version string) error {
	cfg := descriptor{MediaType: PointerMediaType, Digest: digestOf(body), Size: int64(len(body))}
	if err := b.pushBlob(ctx, cfg.Digest, body); err != nil {
		return err
	}
	layers := make([]descriptor, 0, len(p.Files))
	for _, f := range p.Files {
		if f.Blob == nil {
			continue // an empty file is not stored
		}
		layers = append(layers, descriptor{
			MediaType:   FileMediaType + f.Blob.Encoding,
			Digest:      "sha256:" + f.Blob.Sha256,
			Size:        f.Blob.Size,
			Annotations: map[string]string{"org.opencontainers.image.title": f.Path},
		})
	}
	m := manifest{
		SchemaVersion: 2,
		MediaType:     ManifestMediaType,
		Config:        cfg,
		Layers:        layers,
		Annotations:   map[string]string{"org.opencontainers.image.description": "fastvuln bundle stream"},
	}
	if b.Source != "" {
		m.Annotations["org.opencontainers.image.source"] = b.Source
	}
	mb, err := json.Marshal(m)
	if err != nil {
		return err
	}
	// The registry has no If-Match: re-read the tag as late as possible.
	cur, err := b.tagDigest(ctx)
	if err != nil {
		return err
	}
	if cur != version {
		return stream.ErrConcurrentPublish
	}
	resp, err := b.do(ctx, http.MethodPut, b.url("manifests", b.Tag), http.Header{"Content-Type": {ManifestMediaType}}, mb)
	if err != nil {
		return err
	}
	defer drain(resp)
	return b.expect(resp, "put manifest", http.StatusCreated, http.StatusOK)
}

// PutBlob implements stream.Backend; the registry is asked first, and a blob
// it already has is not uploaded.
func (b *Backend) PutBlob(ctx context.Context, sha string, blob []byte) error {
	return b.pushBlob(ctx, "sha256:"+sha, blob)
}

// HasBlob implements stream.Backend with one HEAD of the blob.
func (b *Backend) HasBlob(ctx context.Context, sha string) (bool, error) {
	return b.hasBlob(ctx, "sha256:"+sha)
}

// GetBlob implements stream.Backend.
func (b *Backend) GetBlob(ctx context.Context, sha string) (io.ReadCloser, error) {
	resp, err := b.do(ctx, http.MethodGet, b.url("blobs", "sha256:"+sha), nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer drain(resp)
		return nil, b.statusErr("get blob", resp)
	}
	return resp.Body, nil
}

// ---- registry protocol ----

// manifestAccept also takes the other manifest kinds, so a tag holding some
// other image reads as "not a fastvuln pointer", never as "nothing published"
// (which would let a publisher overwrite it).
var manifestAccept = []string{
	ManifestMediaType,
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Config        descriptor        `json:"config"`
	Layers        []descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// tagDigest returns the digest the tag names, or "" when there is no such tag
// (or repository).
func (b *Backend) tagDigest(ctx context.Context) (string, error) {
	hdr := http.Header{"Accept": manifestAccept}
	resp, err := b.do(ctx, http.MethodHead, b.url("manifests", b.Tag), hdr, nil)
	if err != nil {
		return "", err
	}
	drain(resp) // a HEAD has no body to report
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if err := b.expect(resp, "head tag", http.StatusOK); err != nil {
		return "", err
	}
	if d := resp.Header.Get("Docker-Content-Digest"); d != "" {
		return d, nil
	}
	// Not every registry sends the digest on HEAD: hash the manifest itself.
	resp, err = b.do(ctx, http.MethodGet, b.url("manifests", b.Tag), hdr, nil)
	if err != nil {
		return "", err
	}
	defer drain(resp)
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", b.statusErr("get tag", resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return digestOf(body), nil
}

func (b *Backend) getManifest(ctx context.Context, digest string) (*manifest, error) {
	resp, err := b.do(ctx, http.MethodGet, b.url("manifests", digest), http.Header{"Accept": manifestAccept}, nil)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, b.statusErr("get manifest", resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if digestOf(body) != digest {
		return nil, fmt.Errorf("%w: oci: %s: manifest does not match its digest %s", stream.ErrIntegrity, b, digest)
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("oci: %s: decode manifest: %w", b, err)
	}
	return &m, nil
}

func (b *Backend) getBlob(ctx context.Context, digest string, limit int64) ([]byte, error) {
	resp, err := b.do(ctx, http.MethodGet, b.url("blobs", digest), nil, nil)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, b.statusErr("get blob", resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, err
	}
	if digestOf(body) != digest {
		return nil, fmt.Errorf("%w: oci: %s: blob does not match its digest %s", stream.ErrIntegrity, b, digest)
	}
	return body, nil
}

// hasBlob asks the registry whether the repository holds a blob.
func (b *Backend) hasBlob(ctx context.Context, digest string) (bool, error) {
	resp, err := b.do(ctx, http.MethodHead, b.url("blobs", digest), nil, nil)
	if err != nil {
		return false, err
	}
	drain(resp) // a HEAD has no body to report
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, b.statusErr("head blob", resp)
}

// pushBlob uploads body unless the registry already has it (monolithic
// upload: POST for a session, then one PUT with the digest).
func (b *Backend) pushBlob(ctx context.Context, digest string, body []byte) error {
	// Any answer but "present" uploads: the upload reports what is wrong.
	if ok, _ := b.hasBlob(ctx, digest); ok {
		return nil
	}
	resp, err := b.do(ctx, http.MethodPost, b.url("blobs", "uploads/"), nil, nil)
	if err != nil {
		return err
	}
	defer drain(resp)
	if err := b.expect(resp, "start upload", http.StatusAccepted); err != nil {
		return err
	}
	loc, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
	if err != nil || resp.Header.Get("Location") == "" {
		return fmt.Errorf("oci: %s: upload session without a usable Location", b)
	}
	q := loc.Query()
	q.Set("digest", digest)
	loc.RawQuery = q.Encode()
	put, err := b.do(ctx, http.MethodPut, loc.String(), http.Header{"Content-Type": {"application/octet-stream"}}, body)
	if err != nil {
		return err
	}
	defer drain(put)
	return b.expect(put, "upload blob", http.StatusCreated)
}

// ---- HTTP and auth ----

func (b *Backend) client() *http.Client {
	if b.Client != nil {
		return b.Client
	}
	return http.DefaultClient
}

// do sends one request, answering at most one auth challenge. The body is a
// byte slice so the request can be replayed after the challenge.
// throttleRetries is how many times a request the registry throttled (429,
// 503) is retried; maxThrottleWait caps one wait, whatever Retry-After says.
const (
	throttleRetries = 3
	maxThrottleWait = 30 * time.Second
)

// do sends a request, answering one auth challenge and retrying with backoff
// when the registry throttles: GHCR rate-limits anonymous pulls, and a burst
// of consumers syncing at once should slow down, not fail.
func (b *Backend) do(ctx context.Context, method, u string, hdr http.Header, body []byte) (*http.Response, error) {
	for throttled := 0; ; throttled++ {
		resp, err := b.doAuth(ctx, method, u, hdr, body)
		if err != nil {
			return nil, err
		}
		if (resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable) || throttled == throttleRetries {
			return resp, nil
		}
		wait := retryAfter(resp.Header.Get("Retry-After"), time.Duration(1<<throttled)*time.Second)
		drain(resp)
		if err := b.wait(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// retryAfter reads a Retry-After in seconds (the HTTP-date form falls back to
// def), capped at maxThrottleWait.
func retryAfter(h string, def time.Duration) time.Duration {
	d := def
	if s, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && s >= 0 {
		d = time.Duration(s) * time.Second
	}
	return min(d, maxThrottleWait)
}

func (b *Backend) wait(ctx context.Context, d time.Duration) error {
	if b.sleep != nil {
		return b.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (b *Backend) doAuth(ctx context.Context, method, u string, hdr http.Header, body []byte) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		var rdr io.Reader // nil for no body: an empty non-nil one would be sent chunked
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rdr)
		if err != nil {
			return nil, err
		}
		for k, v := range hdr {
			req.Header[k] = v
		}
		b.mu.Lock()
		if b.auth != "" {
			req.Header.Set("Authorization", b.auth)
		}
		b.mu.Unlock()
		resp, err := b.client().Do(req)
		if err != nil {
			return nil, fmt.Errorf("oci: %s %s: %w", method, u, err)
		}
		if resp.StatusCode != http.StatusUnauthorized || attempt > 0 {
			return resp, nil
		}
		challenge := resp.Header.Get("WWW-Authenticate")
		drain(resp)
		if err := b.authenticate(ctx, challenge); err != nil {
			return nil, err
		}
	}
}

// authenticate answers a WWW-Authenticate challenge: Basic with the
// credentials, or Bearer by fetching a token for the challenge's scope
// (anonymously when there are no credentials, which a public GHCR package
// allows for pulls).
func (b *Backend) authenticate(ctx context.Context, challenge string) error {
	scheme, params := parseChallenge(challenge)
	switch strings.ToLower(scheme) {
	case "basic":
		u, p := b.Username, b.Password
		if c := b.candidates(ctx); u == "" && p == "" && len(c) > 0 {
			u, p = c[0].Username, c[0].Password
		}
		if u == "" && p == "" {
			return fmt.Errorf("%w: %s wants a username and password", ErrUnauthorized, b)
		}
		b.setAuth("Basic " + basic(u, p))
		return nil
	case "bearer":
	default:
		return fmt.Errorf("oci: %s: unsupported auth challenge %q", b, challenge)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || params["realm"] == "" {
		return fmt.Errorf("oci: %s: bearer challenge without a realm: %q", b, challenge)
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	if s := params["scope"]; s != "" {
		q.Set("scope", s)
	}
	realm.RawQuery = q.Encode()
	resp, err := b.token(ctx, realm.String())
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return b.statusErr("token", resp)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return fmt.Errorf("oci: token: %w", err)
	}
	t := tok.Token
	if t == "" {
		t = tok.AccessToken
	}
	if t == "" {
		return errors.New("oci: token response without a token")
	}
	b.setAuth("Bearer " + t)
	return nil
}

// token asks the realm for a token with the configured credentials. An
// anonymous request the registry refuses is asked again with each candidate
// Credentials gives, until one is taken.
func (b *Backend) token(ctx context.Context, realm string) (*http.Response, error) {
	resp, err := b.tokenRequest(ctx, realm, b.Username, b.Password)
	if err != nil || b.Username != "" || b.Password != "" || !refused(resp) {
		return resp, err
	}
	for _, c := range b.candidates(ctx) {
		drain(resp)
		if resp, err = b.tokenRequest(ctx, realm, c.Username, c.Password); err != nil || !refused(resp) {
			if err == nil {
				b.prefer(c)
			}
			return resp, err
		}
	}
	return resp, nil
}

func refused(resp *http.Response) bool {
	return resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
}

func (b *Backend) tokenRequest(ctx context.Context, realm, user, pass string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm, nil)
	if err != nil {
		return nil, err
	}
	if user != "" || pass != "" {
		req.Header.Set("Authorization", "Basic "+basic(user, pass))
	}
	resp, err := b.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("oci: token: %w", err)
	}
	return resp, nil
}

// candidates asks Credentials once and remembers the answer.
func (b *Backend) candidates(ctx context.Context) []Credential {
	if b.Credentials == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.asked {
		b.found = b.Credentials(ctx)
		b.asked = true
	}
	return b.found
}

// prefer keeps only the candidate the registry took, so the next challenge
// tries it alone.
func (b *Backend) prefer(c Credential) {
	b.mu.Lock()
	b.found = []Credential{c}
	b.mu.Unlock()
}

func (b *Backend) setAuth(v string) {
	b.mu.Lock()
	b.auth = v
	b.mu.Unlock()
}

func basic(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// parseChallenge splits `Bearer realm="…",service="…",scope="a:b:pull,push"`
// into its scheme and parameters; quoted values may contain commas.
func parseChallenge(h string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; {
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var val string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				val, after = after[1:], ""
			} else {
				val, after = after[1:1+end], after[2+end:]
			}
		} else {
			val, after, _ = strings.Cut(after, ",")
			after = "," + after
		}
		params[key] = strings.TrimSpace(val)
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(after), ","))
	}
	return scheme, params
}

// ErrUnauthorized means the registry refused the request for lack of
// credentials or permission: set Username and Password (for GHCR, a token
// with read:packages), or check the package is public.
var ErrUnauthorized = errors.New("oci: registry refused the credentials")

// StatusError is an unexpected HTTP status from the registry. errors.As
// gives the code (429, 404, …); a 401 or 403 also matches ErrUnauthorized.
type StatusError struct {
	Repo    string // registry/repository
	Op      string // what was being done
	Code    int
	Status  string
	Message string // the start of the registry's response body
}

func (e *StatusError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("oci: %s: %s: %s %s", e.Repo, e.Op, e.Status, e.Message))
}

func (e *StatusError) Is(target error) bool {
	return target == ErrUnauthorized && (e.Code == http.StatusUnauthorized || e.Code == http.StatusForbidden)
}

func (b *Backend) statusErr(op string, resp *http.Response) error {
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return &StatusError{Repo: b.String(), Op: op, Code: resp.StatusCode, Status: resp.Status, Message: strings.TrimSpace(string(msg))}
}

// expect errors, with the registry's message, unless resp's status is one of
// want. The caller still closes resp.
func (b *Backend) expect(resp *http.Response, op string, want ...int) error {
	for _, w := range want {
		if resp.StatusCode == w {
			return nil
		}
	}
	return b.statusErr(op, resp)
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}

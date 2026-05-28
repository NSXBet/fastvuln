// Package osvfetch defines the pluggable transport contract for OSV data and
// ships an HTTP implementation that targets the public OSV.dev GCS bucket
// layout.
//
// The Source in internal/pkg/osvhttp uses a Fetcher under the hood. By
// default it constructs an HTTPFetcher from BaseURL/MirrorURL. Operators
// who store OSV data behind a custom transport — S3 (native SDK), a
// company-internal API, a local filesystem mirror, etc. — implement
// Fetcher and plug it in:
//
//	osvhttp.Source{
//	    Fetcher: myS3Fetcher{Bucket: "internal-osv", Region: "us-east-1"},
//	}
//
// The wire-format on the other end is unchanged (OSV-style per-ecosystem
// all.zip + modified_id.csv + <id>.json). Implementations are only
// responsible for fetching bytes; parsing happens in the Source layer.
package osvfetch

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strings"
	"time"
)

// Fetcher is the transport contract. Implementations MUST be safe for
// concurrent use across shards (Source calls them serially today, but the
// overlay polls in parallel per shard).
//
// Each method returns the raw body bytes for a single object in the OSV
// data layout. Errors should be retryable when transient; the caller wraps
// any retry/backoff/circuit-breaker logic.
type Fetcher interface {
	// FetchAllZip returns the bytes of <shard>/all.zip.
	FetchAllZip(ctx context.Context, shard string) ([]byte, error)

	// FetchModified returns the bytes of <shard>/modified_id.csv.
	// Implementations MAY support conditional reads (If-Modified-Since)
	// internally and return (nil, ErrNotModified) on hit; the caller will
	// treat that as "no new data since last poll".
	FetchModified(ctx context.Context, shard string) ([]byte, error)

	// FetchRecord returns the bytes of <shard>/<id>.json.
	FetchRecord(ctx context.Context, shard, id string) ([]byte, error)
}

// ErrNotModified is the optional sentinel that a Fetcher can return from
// FetchModified to signal "the upstream confirmed nothing changed since the
// last successful call" (e.g. HTTP 304). Callers treat it as a successful
// no-op poll.
var ErrNotModified = errors.New("osvfetch: not modified")

// ErrCRCMismatch is returned by HTTPFetcher when GCS x-goog-hash CRC32C
// does not match the downloaded body. Re-exported through osvhttp.
var ErrCRCMismatch = errors.New("osvfetch: body CRC32C mismatch")

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// HTTPFetcher is the default OSV.dev-compatible HTTP fetcher. Targets the
// public GCS bucket layout (or any HTTP server that mirrors it).
type HTTPFetcher struct {
	// BaseURL is the upstream root. Empty falls back to the public OSV bucket.
	BaseURL string
	// MirrorURL is consulted when BaseURL fails. Empty disables.
	MirrorURL string
	// Client is the HTTP client used. Nil uses a default with a 60s timeout.
	Client *http.Client
	// MaxRetries on transient failures (default 3).
	MaxRetries int
}

// DefaultBaseURL is the public OSV bucket over HTTP.
const DefaultBaseURL = "https://storage.googleapis.com/osv-vulnerabilities"

func (h *HTTPFetcher) client() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (h *HTTPFetcher) maxRetries() int {
	if h.MaxRetries > 0 {
		return h.MaxRetries
	}
	return 3
}

func (h *HTTPFetcher) bases() []string {
	base := h.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	out := []string{strings.TrimRight(base, "/")}
	if h.MirrorURL != "" {
		out = append(out, strings.TrimRight(h.MirrorURL, "/"))
	}
	return out
}

// FetchAllZip implements Fetcher.
func (h *HTTPFetcher) FetchAllZip(ctx context.Context, shard string) ([]byte, error) {
	return h.fetchPath(ctx, shard+"/all.zip", true)
}

// FetchModified implements Fetcher.
func (h *HTTPFetcher) FetchModified(ctx context.Context, shard string) ([]byte, error) {
	return h.fetchPath(ctx, shard+"/modified_id.csv", false)
}

// FetchRecord implements Fetcher.
func (h *HTTPFetcher) FetchRecord(ctx context.Context, shard, id string) ([]byte, error) {
	return h.fetchPath(ctx, shard+"/"+id+".json", false)
}

func (h *HTTPFetcher) fetchPath(ctx context.Context, path string, verifyCRC bool) ([]byte, error) {
	var lastErr error
	for _, base := range h.bases() {
		body, err := h.doFetch(ctx, base+"/"+path, verifyCRC)
		if err == nil {
			return body, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (h *HTTPFetcher) doFetch(ctx context.Context, url string, verifyCRC bool) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < h.maxRetries(); attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := h.client().Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("osvfetch: %s: status %d", url, resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osvfetch: %s: status %d", url, resp.StatusCode)
		}
		if verifyCRC {
			if hash := resp.Header.Get("x-goog-hash"); hash != "" {
				if want, ok := parseGoogCRC32C(hash); ok {
					if got := crc32.Checksum(body, crcTable); got != want {
						return nil, fmt.Errorf("%w: %s: got %08x want %08x", ErrCRCMismatch, url, got, want)
					}
				}
			}
		}
		return body, nil
	}
	return nil, lastErr
}

func parseGoogCRC32C(header string) (uint32, bool) {
	for _, p := range strings.Split(header, ",") {
		p = strings.TrimSpace(p)
		if !strings.HasPrefix(p, "crc32c=") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(p, "crc32c="))
		if err != nil || len(raw) != 4 {
			continue
		}
		return binary.BigEndian.Uint32(raw), true
	}
	return 0, false
}

// Package osvhttp is a fastvuln Source backed by the OSV.dev GCS bucket.
//
// Layout (validated against https://google.github.io/osv.dev/data/):
//
//	<base>/ecosystems.txt          // newline-separated list of ecosystems
//	<base>/<ECOSYSTEM>/all.zip     // per-ecosystem dump
//	<base>/<ECOSYSTEM>/modified_id.csv  // change feed (used by incremental refresh)
//
// Fetch performs HEAD → GET → stream-unzip → parse, verifying the GCS-provided
// CRC32C (x-goog-hash header) against the body bytes.
package osvhttp

import (
	"archive/zip"
	"bytes"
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

	"github.com/NSXBet/fastvuln/internal/pkg/osv"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

// DefaultBaseURL is OSV.dev's public GCS HTTP endpoint.
const DefaultBaseURL = "https://storage.googleapis.com/osv-vulnerabilities"

// Source fetches OSV data over HTTP from a GCS-hosted bucket.
type Source struct {
	// BaseURL points at the GCS bucket root. Empty falls back to DefaultBaseURL.
	BaseURL string
	// MirrorURL is consulted when BaseURL returns 5xx / network error. Empty disables.
	MirrorURL string
	// HTTPClient is the client used for requests. Nil uses a default with a
	// reasonable timeout.
	HTTPClient *http.Client
	// MaxRetries on transient errors per request (default 3).
	MaxRetries int
	// Ecosystems is the fixed list returned by Shards. Empty falls back to
	// DefaultEcosystems. Sources are free to override for testing or to
	// scope to a subset.
	Ecosystems []string
}

// DefaultEcosystems is the v1 OSV ecosystem list supported out of the box.
// (OSV publishes ~48; this list covers the common application ecosystems.
// Add more as needed; the source is otherwise agnostic.)
var DefaultEcosystems = []string{
	"npm", "PyPI", "Go", "Maven", "NuGet",
	"RubyGems", "crates.io", "Packagist", "Hex", "Pub",
}

// ErrCRCMismatch is returned when GCS x-goog-hash CRC32C does not match the body.
var ErrCRCMismatch = errors.New("osvhttp: body CRC32C mismatch")

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// Name returns "osv-http".
func (s *Source) Name() string { return "osv-http" }

// Shards returns the configured ecosystem list.
func (s *Source) Shards(_ context.Context) ([]string, error) {
	if len(s.Ecosystems) > 0 {
		out := make([]string, len(s.Ecosystems))
		copy(out, s.Ecosystems)
		return out, nil
	}
	out := make([]string, len(DefaultEcosystems))
	copy(out, DefaultEcosystems)
	return out, nil
}

func (s *Source) client() *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (s *Source) maxRetries() int {
	if s.MaxRetries > 0 {
		return s.MaxRetries
	}
	return 3
}

func (s *Source) bases() []string {
	base := s.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	bases := []string{strings.TrimRight(base, "/")}
	if s.MirrorURL != "" {
		bases = append(bases, strings.TrimRight(s.MirrorURL, "/"))
	}
	return bases
}

// Fetch downloads <shard>/all.zip for each requested shard and emits one Entry
// per affected package found.
func (s *Source) Fetch(ctx context.Context, shards []string, emit func(source.Entry) error) error {
	for _, sh := range shards {
		if err := ctx.Err(); err != nil {
			return err
		}
		body, err := s.fetchShard(ctx, sh)
		if err != nil {
			return fmt.Errorf("osvhttp: %s: %w", sh, err)
		}
		if err := emitFromZip(body, sh, emit); err != nil {
			return fmt.Errorf("osvhttp: %s: parse zip: %w", sh, err)
		}
	}
	return nil
}

// fetchShard tries each base URL in order. Returns the verified body bytes.
func (s *Source) fetchShard(ctx context.Context, shard string) ([]byte, error) {
	var lastErr error
	for _, base := range s.bases() {
		url := base + "/" + shard + "/all.zip"
		body, err := s.doFetch(ctx, url)
		if err == nil {
			return body, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (s *Source) doFetch(ctx context.Context, url string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < s.maxRetries(); attempt++ {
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
		resp, err := s.client().Do(req)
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
			lastErr = fmt.Errorf("osvhttp: %s: status %d", url, resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osvhttp: %s: status %d", url, resp.StatusCode)
		}
		if hash := resp.Header.Get("x-goog-hash"); hash != "" {
			if want, ok := parseGoogCRC32C(hash); ok {
				got := crc32.Checksum(body, crcTable)
				if got != want {
					return nil, fmt.Errorf("%w: %s: got %08x want %08x", ErrCRCMismatch, url, got, want)
				}
			}
		}
		return body, nil
	}
	return nil, lastErr
}

// parseGoogCRC32C extracts crc32c=<base64> from a comma-separated x-goog-hash
// header value and returns the big-endian uint32.
func parseGoogCRC32C(header string) (uint32, bool) {
	parts := strings.Split(header, ",")
	for _, p := range parts {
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

func emitFromZip(body []byte, shard string, emit func(source.Entry) error) error {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return err
		}
		rec, err := osv.Parse(data)
		if err != nil {
			return fmt.Errorf("zip entry %s: %w", f.Name, err)
		}
		for _, aff := range rec.Affected {
			if aff.Package.Ecosystem != shard || aff.Package.Name == "" {
				continue
			}
			if err := emit(source.Entry{Shard: shard, Key: aff.Package.Name}); err != nil {
				return err
			}
		}
	}
	return nil
}

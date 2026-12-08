// Package osvhttp is a fastvuln Source backed by OSV-format data.
//
// By default it pulls from the public OSV.dev GCS bucket layout via HTTP
// (osvfetch.HTTPFetcher). Plug a custom osvfetch.Fetcher to swap the
// transport — S3 SDK, a corporate proxy, a local mirror, anything that
// can serve the OSV-format files (<shard>/all.zip, modified_id.csv,
// <id>.json). Parsing of the OSV records is shared regardless of transport.
package osvhttp

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/osv"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/source"
	"github.com/NSXBet/fastvuln/packages/fastvuln/osvfetch"
)

// DefaultBaseURL is OSV.dev's public GCS HTTP endpoint.
const DefaultBaseURL = osvfetch.DefaultBaseURL

// DefaultEcosystems is the v1 OSV ecosystem list supported out of the box.
var DefaultEcosystems = []string{
	"npm", "PyPI", "Go", "Maven", "NuGet",
	"RubyGems", "crates.io", "Packagist", "Hex", "Pub",
}

// ErrCRCMismatch is re-exported from osvfetch for backward compatibility.
var ErrCRCMismatch = osvfetch.ErrCRCMismatch

// Source fetches OSV data via a pluggable Fetcher. The default Fetcher is an
// HTTPFetcher targeting the public GCS bucket; pass a custom Fetcher (S3,
// internal mirror, filesystem, ...) to swap the transport while reusing all
// the OSV-format parsing.
type Source struct {
	// Fetcher is the transport. If nil, an osvfetch.HTTPFetcher is constructed
	// from BaseURL / MirrorURL / HTTPClient / MaxRetries on demand.
	Fetcher osvfetch.Fetcher

	// BaseURL is sugar: when Fetcher is nil, it's passed to the default
	// HTTPFetcher. Ignored when Fetcher is set.
	BaseURL string
	// MirrorURL is sugar: same as BaseURL, for failover.
	MirrorURL string
	// HTTPClient is sugar: same as BaseURL.
	HTTPClient *http.Client
	// MaxRetries is sugar: same as BaseURL.
	MaxRetries int

	// Ecosystems is the fixed list returned by Shards. Empty falls back to
	// DefaultEcosystems.
	Ecosystems []string
}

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

// fetcher resolves the active Fetcher. Lazily constructs an HTTPFetcher from
// the sugar fields when no explicit Fetcher is set.
func (s *Source) fetcher() osvfetch.Fetcher {
	if s.Fetcher != nil {
		return s.Fetcher
	}
	return &osvfetch.HTTPFetcher{
		BaseURL:    s.BaseURL,
		MirrorURL:  s.MirrorURL,
		Client:     s.HTTPClient,
		MaxRetries: s.MaxRetries,
	}
}

// Fetch downloads <shard>/all.zip for each requested shard and emits one Entry
// per affected package found.
func (s *Source) Fetch(ctx context.Context, shards []string, emit func(source.Entry) error) error {
	f := s.fetcher()
	for _, sh := range shards {
		if err := ctx.Err(); err != nil {
			return err
		}
		dlStart := time.Now()
		body, err := f.FetchAllZip(ctx, sh)
		if err != nil {
			return fmt.Errorf("osvhttp: %s: %w", sh, err)
		}
		dlDur := time.Since(dlStart)
		parseStart := time.Now()
		emitted := 0
		wrap := func(e source.Entry) error {
			emitted++
			return emit(e)
		}
		if err := emitFromZip(body, sh, wrap); err != nil {
			return fmt.Errorf("osvhttp: %s: parse zip: %w", sh, err)
		}
		mbps := float64(len(body)) / dlDur.Seconds() / (1024 * 1024)
		slog.Default().Info("osv shard fetched",
			"shard", sh,
			"size_bytes", len(body),
			"size_mib", fmt.Sprintf("%.2f", float64(len(body))/(1024*1024)),
			"download_ms", dlDur.Milliseconds(),
			"throughput_mib_s", fmt.Sprintf("%.2f", mbps),
			"parse_ms", time.Since(parseStart).Milliseconds(),
			"entries", emitted,
		)
	}
	return nil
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

// guard against accidental unused imports when refactoring.
var _ = errors.New

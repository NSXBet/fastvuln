// Package vulndb answers "is this package version vulnerable or malicious?"
// from a fastvuln bundle, in process and offline.
//
// An Engine serves one bundle: either a directory installed by
// [github.com/NSXBet/fastvuln/packages/fastvuln/localdb] (OpenDir, memory-mapped, no
// refresh), or a bundle fetched from a [Source] and refreshed in the
// background (Open), which is what a long-running service wants.
//
// Ecosystems are named as in OSV ("npm", "PyPI", "Go", …): the name picks
// the version comparator. Package names are normalized the way the
// ecosystem does (PyPI is case- and separator-insensitive, for example).
//
// Building bundles is not part of this package: the fastvuln pipeline
// publishes them (see docs/deployment.md).
package vulndb

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// Verdict is the answer to one query.
type Verdict = fst.Verdict

const (
	// VerdictUnknown: the engine cannot tell. The ecosystem is not loaded,
	// the version does not parse, or a range of the package cannot be
	// evaluated against it. A gate must treat it as a failure, not as clean.
	VerdictUnknown = fst.VerdictUnknown
	// VerdictNotVulnerable: no advisory covers the version.
	VerdictNotVulnerable = fst.VerdictNotVulnerable
	// VerdictVulnerable: at least one advisory covers the version.
	VerdictVulnerable = fst.VerdictVulnerable
)

// Kind says what an advisory reports. Kinds are ordered: a larger Kind is
// worse.
type Kind = fst.AdvisoryKind

const (
	// KindVuln is a vulnerability.
	KindVuln = fst.KindVuln
	// KindMalware is a malicious package (OpenSSF MAL-* advisories).
	KindMalware = fst.KindMalware
)

// Severity is a normalized severity: the GitHub label when the advisory has
// one, otherwise the CVSS v3 base score's band. Severities are ordered: a
// larger Severity is worse.
type Severity = fst.Severity

const (
	SeverityUnknown  = fst.SeverityUnknown
	SeverityLow      = fst.SeverityLow
	SeverityMedium   = fst.SeverityMedium
	SeverityHigh     = fst.SeverityHigh
	SeverityCritical = fst.SeverityCritical
)

// Match is one advisory covering a queried version, with its id, kind,
// severity and aliases (other ids for the same issue, such as CVE-*).
type Match = fst.Match

// SnapshotInfo describes the bundle an Engine serves. VerifiedAt, when
// set, is the bound on how stale an answer can be.
type SnapshotInfo = fst.SnapshotInfo

// ErrNotModified is what a Source returns from Fetch when the bundle has
// not changed since the last call.
var ErrNotModified = fst.ErrNotModified

// Source supplies bundles to an Engine opened with Open. Fetch returns the
// whole bundle (a tar), or ErrNotModified when nothing changed since the
// previous call.
//
// A Source may also implement Ack(loaded bool), called after each Fetch
// with whether the engine accepted the bundle, and VerifiedAt() time.Time,
// the publisher's last confirmation that the bundle is current.
// [github.com/NSXBet/fastvuln/packages/fastvuln/stream.Source] implements both.
type Source interface {
	Fetch(ctx context.Context) (io.ReadCloser, error)
}

// FileSource reads the bundle from a file on every refresh.
type FileSource struct {
	Path string
}

// Fetch implements Source.
func (f *FileSource) Fetch(ctx context.Context) (io.ReadCloser, error) {
	return (&fst.FileBundleSource{Path: f.Path}).Fetch(ctx)
}

// Config configures Open.
type Config struct {
	// Ecosystems to load; empty loads every ecosystem in the bundle.
	Ecosystems []string
	// RefreshInterval is how often the engine asks its Source for a newer
	// bundle; zero means every 5 minutes.
	RefreshInterval time.Duration
	// Logger receives refresh failures; nil means slog.Default().
	Logger *slog.Logger
}

// DirOptions configures OpenDir.
type DirOptions struct {
	// Ecosystems to map; empty maps every ecosystem in the directory.
	// Mapping only what the queries need keeps start-up cheaper.
	Ecosystems []string
	// Logger; nil means slog.Default().
	Logger *slog.Logger
}

// Engine answers queries against one bundle. Its methods are safe for
// concurrent use, except Close.
type Engine struct {
	e      *fst.Engine
	static bool // from OpenDir: no Source to refresh from
}

// Open loads a bundle from src and keeps refreshing it in the background,
// every cfg.RefreshInterval (5 minutes by default), until Close. A failed
// refresh keeps the
// current bundle serving.
func Open(ctx context.Context, cfg Config, src Source) (*Engine, error) {
	e, err := fst.Open(ctx, fst.Config{Shards: cfg.Ecosystems, RefreshInterval: cfg.RefreshInterval, Logger: cfg.Logger}, src)
	if err != nil {
		return nil, err
	}
	return &Engine{e: e}, nil
}

// OpenDir opens a bundle directory, as [github.com/NSXBet/fastvuln/packages/fastvuln/localdb]
// installs it. Files are memory-mapped: opening costs well under a
// millisecond and little heap, and pages load as lookups touch them. Files
// are checked against the manifest's sizes, not its hashes
// (localdb.DB.Verify checks hashes).
//
// Close unmaps the files: no lookup may run concurrently with or after it.
func OpenDir(dir string, opts DirOptions) (*Engine, error) {
	e, err := fst.OpenDir(dir, opts.Ecosystems, opts.Logger)
	if err != nil {
		return nil, err
	}
	return &Engine{e: e, static: true}, nil
}

// Check reports whether version of pkg is covered by any advisory. It is
// the cheapest query: it stops at the first covering range.
func (e *Engine) Check(ecosystem, pkg, version string) Verdict {
	return e.e.Check(ecosystem, pkg, version)
}

// Lookup is Check that also returns every advisory covering the version,
// each once. matches is non-empty exactly when the verdict is
// VerdictVulnerable.
func (e *Engine) Lookup(ecosystem, pkg, version string) (Verdict, []Match) {
	return e.e.Lookup(ecosystem, pkg, version)
}

// LookupWithUncertainty is Lookup plus whether the result would be unknown
// without its matches. Use it when policy can remove those matches.
func (e *Engine) LookupWithUncertainty(ecosystem, pkg, version string) (Verdict, []Match, bool) {
	return e.e.LookupWithUncertainty(ecosystem, pkg, version)
}

// NpmAliases returns other indexed spellings of an npm package name.
func (e *Engine) NpmAliases(pkg string) ([]string, error) { return e.e.NpmAliases(pkg) }

// Ecosystems returns the ecosystems loaded.
func (e *Engine) Ecosystems() []string { return e.e.Shards() }

// Snapshot describes the bundle being served; ok is false before the first
// bundle loads.
func (e *Engine) Snapshot() (info SnapshotInfo, ok bool) { return e.e.Snapshot() }

// Refresh asks the Source for a newer bundle now, outside the background
// schedule. On an engine from OpenDir it does nothing: reopen the
// directory instead.
func (e *Engine) Refresh(ctx context.Context) error {
	if e.static {
		return nil
	}
	return e.e.Refresh(ctx)
}

// Close stops background refresh and releases the bundle.
func (e *Engine) Close() error { return e.e.Close() }

// SupportedEcosystem reports whether the engine has a version comparator
// for ecosystem. A query for any other ecosystem is VerdictUnknown.
func SupportedEcosystem(ecosystem string) bool { return fst.SupportedShard(ecosystem) }

// ValidVersion reports whether version parses in ecosystem. It tells an
// unknown verdict caused by the version apart from one caused by an
// advisory's range.
func ValidVersion(ecosystem, version string) bool {
	_, ok := fst.ParseVersion(ecosystem, version)
	return ok
}

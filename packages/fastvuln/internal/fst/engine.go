package fst

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blevesearch/vellum"
)

// Engine is the lookup surface. Open returns a ready-to-query *Engine; refresh
// runs in a background goroutine until Close.
type Engine struct {
	state           atomic.Pointer[engineState]
	checkedAt       atomic.Int64 // unix nanos of the last refresh that confirmed the snapshot current
	loadMu          sync.Mutex   // one Fetch→load→Ack at a time (refresh loop vs Refresh)
	cfg             Config
	bundleSource    BundleSource
	cancel          context.CancelFunc
	refreshDone     chan struct{}
	refreshInterval time.Duration
	logger          *slog.Logger
	closers         []func() error // unmaps the files of an OpenDir engine
}

type engineState struct {
	shards   map[string]*shardState
	builtAt  time.Time
	cursors  map[string]time.Time
	loadedAt time.Time
}

type shardState struct {
	// versions caches parsed versions.dict entries, indexed like the
	// dictionary, so a stored bound is parsed at most once per snapshot rather
	// than on every lookup. That is what keeps PyPI/Maven lookups (regex +
	// big.Int parsing) in the µs range for packages with thousands of
	// enumerated versions. Filled lazily: parsing a whole PyPI dictionary up
	// front costs ~16 MB and is redone on every refresh, while lookups only
	// ever touch the versions of the packages actually queried.
	versions  []atomic.Pointer[parsedVersion]
	fst       *vellum.FST
	fstBytes  []byte
	blob      []byte
	verDict   *FrontCodedDict
	advDict   *FrontCodedDict
	advMeta   *metaTable
	secondary map[string][]parsedRange // pkg → ranges of the delta layer, bounds pre-parsed
	shard     string
}

// Config is the consumer-facing knobs.
type Config struct {
	Repo            string
	ArtifactName    string
	Token           string
	Shards          []string
	RefreshInterval time.Duration
	Logger          *slog.Logger
}

// BundleSource abstracts where the bundle bytes come from.
type BundleSource interface {
	Fetch(ctx context.Context) (io.ReadCloser, error)
}

// ErrNoBundle is returned by Open when the BundleSource cannot locate a bundle.
var ErrNoBundle = errors.New("fst: no bundle available")

// ErrNotModified is returned by a BundleSource's Fetch when the bundle is
// unchanged since its previous Fetch (e.g. an HTTP 304). The engine keeps its
// snapshot and counts the refresh as successful.
var ErrNotModified = errors.New("fst: bundle not modified")

// FetchAcker is implemented by a BundleSource that needs to know whether the
// engine actually loaded what Fetch returned. Ack(true) follows a swap or an
// ErrNotModified; Ack(false) follows any failure, so a source that remembers
// "already have this version" (an ETag) can forget it and fetch again next
// time. Without it, a bundle that downloads but fails to load would be
// answered "not modified" forever while the engine kept serving the old one.
type FetchAcker interface {
	Ack(loaded bool)
}

// FilesSource is implemented by a BundleSource that downloads a bundle file
// by file (a stream, ADR-0016). The engine loads those files as they are,
// instead of a tarball joined from them and read back out of it: one copy of
// the bundle in memory while it loads, not three. FetchFiles returns the
// files by path, manifest.json included, and ErrNotModified as Fetch does.
type FilesSource interface {
	FetchFiles(ctx context.Context) (map[string][]byte, error)
}

// VerifiedAtReporter is implemented by a BundleSource that knows when the
// publisher last confirmed its bundle current — a run that found nothing new
// still confirms it. Snapshot surfaces it as SnapshotInfo.VerifiedAt.
type VerifiedAtReporter interface {
	VerifiedAt() time.Time
}

// Open builds an Engine from the given BundleSource and starts the refresh goroutine.
func Open(ctx context.Context, cfg Config, src BundleSource) (*Engine, error) {
	if cfg.RefreshInterval == 0 {
		cfg.RefreshInterval = 5 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	for _, s := range cfg.Shards {
		if !SupportedShard(s) {
			return nil, fmt.Errorf("fst: no version comparator for shard %q; every lookup would answer not-vulnerable", s)
		}
	}
	e := &Engine{
		cfg:             cfg,
		bundleSource:    src,
		refreshInterval: cfg.RefreshInterval,
		logger:          cfg.Logger,
	}
	if err := e.loadOnce(ctx); err != nil {
		return nil, err
	}
	refreshCtx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.refreshDone = make(chan struct{})
	go e.refreshLoop(refreshCtx)
	return e, nil
}

// OpenFromGitHubArtifact creates an Engine backed by a GitHub Actions artifact.
// The GitHub download logic is stubbed; provide a GitHubArtifactSource for production use.
func OpenFromGitHubArtifact(ctx context.Context, cfg Config) (*Engine, error) {
	src := &GitHubArtifactSource{
		Repo:         cfg.Repo,
		ArtifactName: cfg.ArtifactName,
		Token:        cfg.Token,
	}
	return Open(ctx, cfg, src)
}

// Verdict is the outcome of Check.
type Verdict uint8

const (
	// VerdictUnknown means the engine cannot answer: no snapshot loaded, shard
	// not loaded, a version it cannot parse, or a stored range it cannot
	// evaluate. It is NOT "clean"; a fail-closed caller must treat it as a
	// lookup failure.
	VerdictUnknown Verdict = iota
	// VerdictNotVulnerable means no advisory in the snapshot covers the version.
	VerdictNotVulnerable
	// VerdictVulnerable means at least one advisory's range covers the version.
	VerdictVulnerable
)

func (v Verdict) String() string {
	switch v {
	case VerdictNotVulnerable:
		return "not_vulnerable"
	case VerdictVulnerable:
		return "vulnerable"
	default:
		return "unknown"
	}
}

// IsKnownVulnerable returns true iff the queried version falls inside any
// vulnerable range recorded for (shard, pkg).
//
// false conflates "clean" with "cannot tell" (see VerdictUnknown). Anything
// that gates on the answer should call Check instead.
func (e *Engine) IsKnownVulnerable(shard, pkg, version string) bool {
	return e.Check(shard, pkg, version) == VerdictVulnerable
}

// Check evaluates (shard, pkg, version) against the loaded snapshot.
//
// A covering range wins: if any range contains the version the verdict is
// VerdictVulnerable even when another range of the package can't be evaluated.
// Otherwise one unevaluable range makes the verdict VerdictUnknown, because
// that range might be the one covering the version.
//
// Check has its own walk, separate from Lookup's: it is the hot path of
// every gate, and sharing Lookup's (match collection, metadata) cost it
// ~10% on large rows. TestLookupAgreesWithCheck keeps the two verdicts equal.
func (e *Engine) Check(shard, pkg, version string) Verdict {
	st := e.state.Load()
	if st == nil {
		return VerdictUnknown
	}
	s, ok := st.shards[shard]
	if !ok {
		return VerdictUnknown
	}
	qv, ok := ParseVersion(shard, version)
	if !ok {
		return VerdictUnknown
	}
	pkg = NormalizePkg(shard, pkg)

	// Secondary (delta layer) takes precedence and is evaluated first.
	if s.secondary != nil {
		if ranges, ok := s.secondary[pkg]; ok {
			// Secondary has a row for this pkg: it is the authoritative full
			// range list (rebuilt per advisory on delta apply), so skip the base layer.
			v := VerdictNotVulnerable
			for _, r := range ranges {
				contains, evaluable := evalRange(qv, r.intro, r.fixed, r.kind)
				if contains {
					return VerdictVulnerable
				}
				if !evaluable {
					v = VerdictUnknown
				}
			}
			return v
		}
	}

	if s.fst == nil {
		return VerdictUnknown
	}
	val, found, err := s.fst.Get(PkgKey(pkg))
	if err != nil {
		return VerdictUnknown
	}
	if !found {
		return VerdictNotVulnerable
	}
	offset := val >> 24
	length := val & 0xFFFFFF
	if int(offset)+int(length) > len(s.blob) {
		return VerdictUnknown
	}
	return checkRow(s, qv, s.blob[offset:offset+length])
}

// checkRow is Check's walk of a base row: stop at the first covering range.
func checkRow(s *shardState, qv CanonicalVersion, row []byte) Verdict {
	count, n := binary.Uvarint(row)
	if n <= 0 {
		return VerdictUnknown
	}
	b := row[n:]
	v := VerdictNotVulnerable
	for i := uint64(0); i < count; i++ {
		introID, n1 := binary.Uvarint(b)
		if n1 <= 0 {
			return VerdictUnknown
		}
		b = b[n1:]
		fixID, n2 := binary.Uvarint(b)
		if n2 <= 0 {
			return VerdictUnknown
		}
		b = b[n2:]
		if len(b) == 0 {
			return VerdictUnknown
		}
		kind := b[0]
		b = b[1:]
		_, n3 := binary.Uvarint(b) // the advisory: Lookup's business
		if n3 <= 0 {
			return VerdictUnknown
		}
		b = b[n3:]
		intro, ok1 := s.bound(introID)
		fixed, ok2 := s.bound(fixID)
		if !ok1 || !ok2 {
			return VerdictUnknown
		}
		contains, evaluable := evalRange(qv, intro, fixed, kind)
		if contains {
			return VerdictVulnerable
		}
		if !evaluable {
			v = VerdictUnknown
		}
	}
	return v
}

// Match is one advisory covering a queried version.
type Match struct {
	ID       string       `json:"id"`
	Kind     AdvisoryKind `json:"kind"`
	Severity Severity     `json:"severity"`
	Aliases  []string     `json:"aliases,omitempty"`
}

// Lookup is Check that also reports every advisory covering the version, each
// once, in the order the index holds them. The verdict follows Check's rules;
// matches is non-empty exactly when the verdict is VerdictVulnerable. It walks
// all of the package's ranges, so it costs more than Check on a hit.
func (e *Engine) Lookup(shard, pkg, version string) (Verdict, []Match) {
	v, matches, _ := e.LookupWithUncertainty(shard, pkg, version)
	return v, matches
}

// LookupWithUncertainty also reports whether the answer would be unknown
// without the matches. A covering range can otherwise mask an undecided one.
func (e *Engine) LookupWithUncertainty(shard, pkg, version string) (Verdict, []Match, bool) {
	v, matches := e.lookup(shard, pkg, version)
	if len(matches) > 0 {
		return VerdictVulnerable, matches, v == VerdictUnknown
	}
	return v, nil, v == VerdictUnknown
}

// lookup returns the verdict independently of the ranges that do match.
func (e *Engine) lookup(shard, pkg, version string) (Verdict, []Match) {
	st := e.state.Load()
	if st == nil {
		return VerdictUnknown, nil
	}
	s, ok := st.shards[shard]
	if !ok {
		return VerdictUnknown, nil
	}

	qv, ok := ParseVersion(shard, version)
	if !ok {
		return VerdictUnknown, nil
	}

	pkg = NormalizePkg(shard, pkg)

	// Secondary (delta layer) takes precedence and is evaluated first.
	if s.secondary != nil {
		if ranges, ok := s.secondary[pkg]; ok {
			// Secondary has a row for this pkg: it is the authoritative full
			// range list (rebuilt per advisory on delta apply), so skip the base layer.
			v := VerdictNotVulnerable
			var matches []Match
			for _, r := range ranges {
				contains, evaluable := evalRange(qv, r.intro, r.fixed, r.kind)
				if contains {
					matches = addMatch(matches, r.adv, r.meta)
				} else if !evaluable {
					v = VerdictUnknown
				}
			}
			return v, matches
		}
	}

	if s.fst == nil {
		return VerdictUnknown, nil
	}
	val, found, err := s.fst.Get(PkgKey(pkg))
	if err != nil {
		return VerdictUnknown, nil
	}
	if !found {
		return VerdictNotVulnerable, nil
	}
	offset := val >> 24
	length := val & 0xFFFFFF
	if int(offset)+int(length) > len(s.blob) {
		return VerdictUnknown, nil
	}
	return lookupRow(s, qv, s.blob[offset:offset+length])
}

// addMatch appends adv unless it is already there (an advisory can cover a
// version through several of its ranges).
func addMatch(ms []Match, adv string, meta AdvisoryMeta) []Match {
	for _, m := range ms {
		if m.ID == adv {
			return ms
		}
	}
	return append(ms, Match{ID: adv, Kind: meta.Kind, Severity: meta.Severity, Aliases: meta.Aliases})
}

// lookupRow is Lookup's walk of a base row: every covering advisory.
func lookupRow(s *shardState, qv CanonicalVersion, row []byte) (Verdict, []Match) {
	count, n := binary.Uvarint(row)
	if n <= 0 {
		return VerdictUnknown, nil
	}
	b := row[n:]
	v := VerdictNotVulnerable
	var matches []Match
	for i := uint64(0); i < count; i++ {
		introID, n1 := binary.Uvarint(b)
		if n1 <= 0 {
			return VerdictUnknown, nil
		}
		b = b[n1:]
		fixID, n2 := binary.Uvarint(b)
		if n2 <= 0 {
			return VerdictUnknown, nil
		}
		b = b[n2:]
		if len(b) == 0 {
			return VerdictUnknown, nil
		}
		kind := b[0]
		b = b[1:]
		advID, n3 := binary.Uvarint(b)
		if n3 <= 0 {
			return VerdictUnknown, nil
		}
		b = b[n3:]

		// ID 0 = unbounded; IDs are 1-based for versions.
		intro, ok1 := s.bound(introID)
		fixed, ok2 := s.bound(fixID)
		if !ok1 || !ok2 {
			return VerdictUnknown, nil
		}

		contains, evaluable := evalRange(qv, intro, fixed, kind)
		if contains {
			id := s.advDict.Lookup(int(advID))
			meta, ok := s.advMeta.get(int(advID))
			if id == "" || !ok {
				// A covering range whose advisory can't be named still means
				// vulnerable; report it rather than drop the hit.
				meta = AdvisoryMeta{Kind: KindVuln}
				if id == "" {
					id = fmt.Sprintf("unknown-advisory-%d", advID)
				}
			}
			matches = addMatch(matches, id, meta)
		} else if !evaluable {
			v = VerdictUnknown
		}
	}
	return v, matches
}

// parsedRange is a secondary-layer range with its bounds already parsed.
type parsedRange struct {
	intro, fixed bound
	kind         uint8
	adv          string
	meta         AdvisoryMeta
}

// parsedVersion is one cache slot; v is nil when the comparator rejected it.
type parsedVersion struct{ v CanonicalVersion }

// bound resolves a 1-based version ID from the ranges blob (0 = unbounded).
// ok=false means the ID is outside the dictionary — a corrupt row.
//
// Every dictionary entry is a real version: an interval's "0" introduced
// bound is encoded as ID 0, so a stored "0" only ever comes from an
// enumerated version. Two lookups racing on an empty slot both parse and
// store the same value, which is safe.
func (s *shardState) bound(id uint64) (bound, bool) {
	if id == 0 {
		return bound{unbounded: true}, true
	}
	if id > uint64(len(s.versions)) {
		return bound{}, false
	}
	slot := &s.versions[id-1]
	p := slot.Load()
	if p == nil {
		v, _ := ParseVersion(s.shard, s.verDict.Lookup(int(id)-1))
		p = &parsedVersion{v: v}
		slot.Store(p)
	}
	return bound{v: p.v}, true
}

// newShardState prepares an unpacked shard for lookups.
func newShardState(name string, sd *shardData) (*shardState, error) {
	f, err := vellum.Load(sd.fstBytes)
	if err != nil {
		return nil, fmt.Errorf("fst: load shard %q: %w", name, err)
	}
	var secondary map[string][]parsedRange
	if len(sd.secondaryBin) > 0 {
		raw, err := decodeSecondaryRanges(sd.secondaryBin)
		if err != nil {
			return nil, fmt.Errorf("fst: decode secondary %q: %w", name, err)
		}
		// Parsed once here, like the base's version cache: every package a
		// delta touched lives in this layer until the next compaction, and
		// re-parsing its bounds per lookup is the ~2 ms PyPI cost again.
		secondary = make(map[string][]parsedRange, len(raw))
		for pkg, rs := range raw {
			parsed := make([]parsedRange, 0, len(rs)) // empty, not nil: a tombstone still masks the base
			for _, r := range rs {
				parsed = append(parsed, parsedRange{
					intro: parseBound(name, r.Intro, r.Kind != KindPoint),
					fixed: parseBound(name, r.Fixed, false),
					kind:  r.Kind,
					adv:   r.Adv,
					meta:  r.MetaOf(),
				})
			}
			secondary[pkg] = parsed
		}
	}
	return &shardState{
		versions:  make([]atomic.Pointer[parsedVersion], sd.meta.UniqueVersions),
		fst:       f,
		fstBytes:  sd.fstBytes,
		blob:      sd.rangesBlob,
		verDict:   sd.verDict,
		advDict:   sd.advDict,
		advMeta:   sd.advMeta,
		secondary: secondary,
		shard:     name,
	}, nil
}

// SnapshotInfo describes the snapshot an Engine is currently serving.
type SnapshotInfo struct {
	// BuiltAt is when the bundle was first built (build-full).
	BuiltAt time.Time
	// Cursors is, per loaded shard, the newest OSV modification the index
	// reflects. It is NOT a staleness bound on its own: a quiet ecosystem's
	// cursor legitimately stays days old. Use VerifiedAt for that.
	Cursors map[string]time.Time
	// LoadedAt is when this process last swapped in a snapshot. It stops
	// advancing whenever the bundle doesn't change, so it isn't a health signal.
	LoadedAt time.Time
	// CheckedAt is when a refresh last succeeded — swapped in a new snapshot
	// or confirmed the current one unchanged. One that stops advancing means
	// this process can no longer reach its BundleSource.
	CheckedAt time.Time
	// VerifiedAt is when the publisher last confirmed the bundle current
	// against OSV, if the BundleSource reports it (VerifiedAtReporter); zero
	// otherwise. now - VerifiedAt is the bound on how stale a verdict can be.
	VerifiedAt time.Time
}

// Snapshot reports what the engine is serving; ok=false when nothing is loaded.
func (e *Engine) Snapshot() (SnapshotInfo, bool) {
	st := e.state.Load()
	if st == nil {
		return SnapshotInfo{}, false
	}
	cursors := make(map[string]time.Time, len(st.cursors))
	for k, v := range st.cursors {
		cursors[k] = v
	}
	info := SnapshotInfo{BuiltAt: st.builtAt, Cursors: cursors, LoadedAt: st.loadedAt}
	if n := e.checkedAt.Load(); n != 0 {
		info.CheckedAt = time.Unix(0, n)
	}
	if r, ok := e.bundleSource.(VerifiedAtReporter); ok {
		info.VerifiedAt = r.VerifiedAt()
	}
	return info, true
}

// Shards returns the shard names currently loaded.
func (e *Engine) Shards() []string {
	st := e.state.Load()
	if st == nil {
		return nil
	}
	out := make([]string, 0, len(st.shards))
	for k := range st.shards {
		out = append(out, k)
	}
	return out
}

// Close stops the refresh goroutine.
func (e *Engine) Close() error {
	if e.cancel != nil {
		e.cancel()
		<-e.refreshDone
	}
	e.state.Store(nil)
	closers := e.closers
	e.closers = nil
	return errClosers(closers)
}

// Refresh fetches and, if it changed, swaps in the bundle now, outside the
// background schedule. On error the current snapshot keeps serving.
func (e *Engine) Refresh(ctx context.Context) error {
	return e.loadOnce(ctx)
}

func (e *Engine) loadOnce(ctx context.Context) error {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	err := e.load(ctx)
	if a, ok := e.bundleSource.(FetchAcker); ok {
		a.Ack(err == nil)
	}
	return err
}

func (e *Engine) load(ctx context.Context) error {
	manifest, shards, err := e.fetch(ctx)
	if errors.Is(err, ErrNotModified) && e.state.Load() != nil {
		e.checkedAt.Store(time.Now().UnixNano())
		return nil
	}
	if err != nil {
		return err
	}

	wanted := map[string]struct{}{}
	for _, s := range e.cfg.Shards {
		wanted[s] = struct{}{}
	}

	state := &engineState{
		shards:   make(map[string]*shardState, len(shards)),
		builtAt:  manifest.BuiltAt,
		cursors:  map[string]time.Time{},
		loadedAt: time.Now(),
	}
	for _, name := range manifest.Shards {
		if _, ok := wanted[name]; !ok {
			continue
		}
		s, ok := shards[name]
		if !ok {
			continue
		}
		ss, err := newShardState(name, s)
		if err != nil {
			return err
		}
		state.cursors[name] = manifest.Cursors[name]
		state.shards[name] = ss
	}

	for want := range wanted {
		if _, ok := state.shards[want]; !ok {
			return fmt.Errorf("fst: shard %q missing from bundle (have %v)", want, manifest.Shards)
		}
	}

	e.state.Store(state)
	e.checkedAt.Store(state.loadedAt.UnixNano())
	e.logger.Info("fst: snapshot loaded",
		"shards", len(state.shards),
		"built_at", manifest.BuiltAt.Format(time.RFC3339),
		"cursor", manifest.Cursor.Format(time.RFC3339))
	return nil
}

// fetch gets the bundle from the source and unpacks it, from its files when
// the source has them (FilesSource), else from its tarball.
func (e *Engine) fetch(ctx context.Context) (*Manifest, map[string]*shardData, error) {
	var manifest *Manifest
	var shards map[string]*shardData
	if fs, ok := e.bundleSource.(FilesSource); ok {
		files, err := fs.FetchFiles(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrNoBundle, err)
		}
		manifest, shards, err = UnpackFiles(files)
		if err != nil {
			return nil, nil, fmt.Errorf("fst: unpack: %w", err)
		}
		return manifest, shards, nil
	}
	rc, err := e.bundleSource.Fetch(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrNoBundle, err)
	}
	defer rc.Close()
	manifest, shards, err = UnpackBundle(rc)
	if err != nil {
		return nil, nil, fmt.Errorf("fst: unpack: %w", err)
	}
	return manifest, shards, nil
}

func (e *Engine) refreshLoop(ctx context.Context) {
	defer close(e.refreshDone)
	ticker := time.NewTicker(e.refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.loadOnce(ctx); err != nil {
				e.logger.Warn("fst: refresh failed", "err", err)
			}
		}
	}
}

// FileBundleSource re-reads a local file each fetch.
type FileBundleSource struct {
	Path string
}

func (f *FileBundleSource) Fetch(_ context.Context) (io.ReadCloser, error) {
	return os.Open(f.Path)
}

// GitHubArtifactSource downloads a bundle from GitHub Actions artifacts.
// TODO: implement GH API download (Phase 3).
type GitHubArtifactSource struct {
	Repo         string
	ArtifactName string
	Token        string
}

func (g *GitHubArtifactSource) Fetch(_ context.Context) (io.ReadCloser, error) {
	return nil, fmt.Errorf("fst: GitHubArtifactSource.Fetch not yet implemented (Phase 3)")
}

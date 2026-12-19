// Package localdb keeps advisory databases on disk for the CLI and its
// integrations: one directory per source, holding the unpacked bundle that
// lookups memory-map and the state a freshness check needs.
//
// Layout of a source directory:
//
//	CURRENT                 name of the live data directory
//	db-<sha>-<n>-<r>/       a bundle directory (fst.WriteDir)
//	db-…/state.json         where it came from and when it was last confirmed
//
// A sync writes a new data directory completely, then replaces CURRENT with a
// rename, so a reader sees either the old database or the new one, never a
// mix. A file the new bundle shares with the live one is a hard link to it,
// not a second copy and not a download (ADR-0016). Old data directories are removed after a grace period; a process that
// still maps one keeps reading it (POSIX), or the removal is retried later.
package localdb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// StateFormatVersion is bumped when State changes incompatibly.
const StateFormatVersion = 1

const (
	currentFile = "CURRENT"
	stateFile   = "state.json"
	dataPrefix  = "db-"
	// cleanupGrace keeps a replaced data directory this long, so a process
	// that read CURRENT just before the swap can still open it.
	cleanupGrace = 10 * time.Minute
	// Verify tolerates small clock differences without trusting future freshness.
	clockSkew = 2 * time.Minute
)

// ErrMissing means the stream has no local database yet.
var ErrMissing = errors.New("localdb: no local database (run fastvuln sync)")

// State describes the live database of a source.
type State struct {
	FormatVersion int `json:"format_version"`
	// Origin is where the database came from: a stream reference
	// (ghcr.io/…:current, s3://…), "osv-dumps", or "feed:<name>".
	Origin string `json:"origin"`
	// Source is the advisory database (the manifest's source, e.g. "osv").
	Source       string   `json:"source"`
	BundleSha256 string   `json:"bundle_sha256"`
	Shards       []string `json:"shards"`
	// PointerVersion is the stream pointer's version at the last sync, for
	// a conditional read next time.
	PointerVersion string    `json:"pointer_version,omitempty"`
	BuiltAt        time.Time `json:"built_at"`
	// Feed fields describe the last accepted body and scope its validator
	// without persisting the resource URL, which can include credentials.
	Validator         string                       `json:"validator,omitempty"`
	ResourceURLSha256 string                       `json:"resource_url_sha256,omitempty"`
	BodySha256        string                       `json:"body_sha256,omitempty"`
	FeedBuildRevision string                       `json:"feed_build_revision,omitempty"`
	FetchedAt         time.Time                    `json:"fetched_at,omitzero"`
	RecordCount       int                          `json:"record_count,omitempty"`
	ShardRecordCounts map[string]int               `json:"shard_record_counts,omitempty"`
	FeedResources     map[string]FeedResourceState `json:"feed_resources,omitempty"`
	// VerifiedAt is when the origin last confirmed the data current:
	// the publisher for a stream, or the last successful local feed sync.
	VerifiedAt time.Time `json:"verified_at"`
	// CheckedAt is when a sync last reached the origin and confirmed it.
	CheckedAt time.Time `json:"checked_at"`
	// FailedAt and LastError record the last sync failure. Stream syncs
	// use them to back off; a successful sync clears them.
	FailedAt  time.Time `json:"failed_at,omitzero"`
	LastError string    `json:"last_error,omitempty"`
}

// FeedResourceState belongs to one URL in a committed multi-resource feed.
type FeedResourceState struct {
	Validator   string `json:"validator,omitempty"`
	BodySHA256  string `json:"body_sha256"`
	DroppedRows int    `json:"dropped_rows"`
}

// FeedFailure is a failed attempt made before a feed had an installed pair.
type FeedFailure struct {
	At      time.Time `json:"at"`
	Message string    `json:"message"`
}

// SyncFailure is the last observed sync failure class and timestamp for a
// cache slot. It carries no origin or error text and may exist before an
// installed snapshot. A newer CheckedAt supersedes it.
type SyncFailure struct {
	At   time.Time `json:"at"`
	Code string    `json:"code"`
}

func (d *DB) SyncFailure() (SyncFailure, error) {
	var failure SyncFailure
	b, err := os.ReadFile(filepath.Join(d.Dir, "sync-failure.json"))
	if err != nil {
		return failure, err
	}
	err = json.Unmarshal(b, &failure)
	return failure, err
}

func (d *DB) WriteSyncFailure(failure SyncFailure) error {
	b, err := json.Marshal(failure)
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(d.Dir, "sync-failure.json"), b)
}

// ClearSyncFailure removes the marker after a successful sync. The caller
// must hold the same lock used to record failures.
func (d *DB) ClearSyncFailure() error {
	err := os.Remove(filepath.Join(d.Dir, "sync-failure.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// FeedFailure reads the failure recorded before the first successful install.
func (d *DB) FeedFailure() (FeedFailure, error) {
	var attempt FeedFailure
	b, err := os.ReadFile(filepath.Join(d.Dir, "feed-failure.json"))
	if err != nil {
		return attempt, err
	}
	err = json.Unmarshal(b, &attempt)
	return attempt, err
}

// WriteFeedFailure records a failed attempt without creating a usable database.
// A caller must hold the database sync lock.
func (d *DB) WriteFeedFailure(f FeedFailure) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(d.Dir, "feed-failure.json"), b)
}

// ClearFeedFailure removes the first-install marker after a successful install.
func (d *DB) ClearFeedFailure() error {
	err := os.Remove(filepath.Join(d.Dir, "feed-failure.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Freshness is the state of a local database against a maximum age.
type Freshness string

const (
	Fresh   Freshness = "fresh"
	Stale   Freshness = "stale"
	Missing Freshness = "missing"
)

// Freshness reports whether the database is within maxAge of its VerifiedAt,
// and its age. A missing or future VerifiedAt is not fresh.
func (s *State) Freshness(now time.Time, maxAge time.Duration) (Freshness, time.Duration) {
	if s == nil {
		return Missing, 0
	}
	if s.VerifiedAt.IsZero() {
		return Stale, 0
	}
	age := now.Sub(s.VerifiedAt)
	if age < 0 {
		return Stale, 0
	}
	if age > maxAge {
		return Stale, age
	}
	return Fresh, age
}

// DB is one source's local database.
type DB struct {
	Dir string
	// Now is the clock (tests); nil means time.Now.
	Now func() time.Time
}

// DefaultRoot is $FASTVULN_CACHE_DIR, else <user cache dir>/fastvuln.
func DefaultRoot() (string, error) {
	if d := os.Getenv("FASTVULN_CACHE_DIR"); d != "" {
		return d, nil
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("localdb: %w (set FASTVULN_CACHE_DIR)", err)
	}
	return filepath.Join(d, "fastvuln"), nil
}

// Open returns the database of stream name under root. Nothing is read yet.
func Open(root, name string) (*DB, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return nil, fmt.Errorf("localdb: invalid stream name %q", name)
	}
	return &DB{Dir: filepath.Join(root, name)}, nil
}

func (d *DB) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

// current returns the live data directory, or ErrMissing.
func (d *DB) current() (string, error) {
	b, err := os.ReadFile(filepath.Join(d.Dir, currentFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrMissing
	}
	if err != nil {
		return "", fmt.Errorf("localdb: %w", err)
	}
	name := strings.TrimSpace(string(b))
	if !strings.HasPrefix(name, dataPrefix) || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("localdb: %s names %q", currentFile, name)
	}
	return filepath.Join(d.Dir, name), nil
}

// State returns the live database's state, or ErrMissing.
func (d *DB) State() (*State, error) {
	dir, err := d.current()
	if err != nil {
		return nil, err
	}
	return readState(dir)
}

func readState(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, fmt.Errorf("localdb: %w", err)
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("localdb: %s: %w", stateFile, err)
	}
	if st.FormatVersion != StateFormatVersion {
		return nil, fmt.Errorf("localdb: state format %d, want %d (run fastvuln sync)", st.FormatVersion, StateFormatVersion)
	}
	return &st, nil
}

// Install makes bundle, a bundle tarball held in memory, the live database.
// The bundle is verified and fully written before it replaces the old one.
// The caller's sha must be hexadecimal. State takes its bundle identity from
// the on-disk manifest, and CheckedAt defaults to now.
func (d *DB) Install(bundle []byte, st State, sha string) error {
	return d.InstallContext(context.Background(), bundle, st, sha)
}

// InstallContext is Install with optional phase recording from ctx.
func (d *DB) InstallContext(ctx context.Context, bundle []byte, st State, sha string) error {
	if !isHex(sha) {
		return fmt.Errorf("localdb: bundle sha256 %q is not hex", sha)
	}
	rec := events.FromContext(ctx)
	_, err := d.install(rec, st, func(dir string) (*fst.Manifest, InstallReport, error) {
		sp := rec.Start(events.SpanSyncVerify)
		defer rec.End(sp)
		m, err := fst.WriteBundleDir(bytes.NewReader(bundle), dir)
		rec.Set(sp, events.Int(events.AttrBytes, len(bundle)))
		if sp >= 0 && m != nil {
			rec.Set(sp, events.Int(events.AttrFiles, len(m.Files())+1))
		}
		return m, InstallReport{}, err
	})
	return err
}

// Files is a bundle to install file by file, as a sync from a stream does.
type Files struct {
	// Manifest is the bundle's manifest.json. It names every other file by
	// its sha256, and its own sha256 becomes State.BundleSha256.
	Manifest []byte
	// Fetch writes one file of the bundle to w; path is "<shard>/<file>".
	// It is called only for the files the live database cannot supply.
	Fetch func(path string, w io.Writer) error
	// NoReuse fetches every file, even those the live database holds.
	NoReuse bool
}

// InstallReport says where the files of an installed database came from:
// fetched, or reused from the database it replaced.
type InstallReport = fst.DirReport

// InstallFiles makes the bundle f describes the live database. A file the
// live database already holds, by the sha256 in both manifests, is linked
// (or copied) from it after being hashed again; every other file comes from
// f.Fetch and is hashed as it is written. Nothing replaces the old database
// before every file matches the manifest and the new directory opens. st is
// completed as by Install.
func (d *DB) InstallFiles(f Files, st State) (InstallReport, error) {
	return d.InstallFilesContext(context.Background(), f, st)
}

// InstallFilesContext is InstallFiles with optional phase recording from ctx.
func (d *DB) InstallFilesContext(ctx context.Context, f Files, st State) (InstallReport, error) {
	rec := events.FromContext(ctx)
	return d.install(rec, st, func(dir string) (*fst.Manifest, InstallReport, error) {
		prev := ""
		if !f.NoReuse {
			if cur, err := d.current(); err == nil {
				prev = cur
			}
		}
		return fst.WriteDirRecorded(rec, dir, f.Manifest, prev, f.Fetch)
	})
}

// install swaps in the data directory write builds.
func (d *DB) install(rec *events.Recorder, st State, write func(dir string) (*fst.Manifest, InstallReport, error)) (InstallReport, error) {
	// Owner only: which packages a machine checks, and the database it
	// trusts, are nobody else's business or to replace.
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return InstallReport{}, fmt.Errorf("localdb: %w", err)
	}
	tmp, err := os.MkdirTemp(d.Dir, ".tmp-")
	if err != nil {
		return InstallReport{}, fmt.Errorf("localdb: %w", err)
	}
	defer os.RemoveAll(tmp) // a no-op once renamed
	data := filepath.Join(tmp, "db")
	m, rep, err := write(data)
	if err != nil {
		return InstallReport{}, err
	}
	sp := rec.Start(events.SpanSyncInstall)
	defer rec.End(sp)
	if sp >= 0 {
		rec.Set(sp, events.Int(events.AttrFiles, len(m.Files())+1))
	}
	sha, err := manifestHash(data)
	if err != nil {
		return InstallReport{}, err
	}
	st.FormatVersion = StateFormatVersion
	st.Source = m.Source
	st.BuiltAt = m.BuiltAt
	st.Shards = append([]string(nil), m.Shards...)
	st.BundleSha256 = sha
	if st.CheckedAt.IsZero() {
		st.CheckedAt = d.now()
	}
	if err := writeState(data, &st); err != nil {
		return InstallReport{}, err
	}

	short := sha
	if len(short) > 12 {
		short = short[:12]
	}
	// The grace period of the directory this install replaces runs from
	// now, not from when it was written: it may have been live for days, and
	// a reader that read CURRENT a moment ago is about to open it. Touched
	// before the swap, so no cleanup (here or in another process) sees it
	// replaced with its old mtime.
	if retired, err := d.current(); err == nil {
		now := d.now()
		if err := os.Chtimes(retired, now, now); err != nil && !errors.Is(err, os.ErrNotExist) {
			return InstallReport{}, fmt.Errorf("localdb: %w", err)
		}
	}
	// The temporary directory's random suffix keeps two installs of the
	// same bundle at the same instant (two syncs racing) apart.
	final := filepath.Join(d.Dir, fmt.Sprintf("%s%s-%d-%s", dataPrefix, short, d.now().UnixNano(), strings.TrimPrefix(filepath.Base(tmp), ".tmp-")))
	if err := os.Rename(data, final); err != nil {
		return InstallReport{}, fmt.Errorf("localdb: %w", err)
	}
	if err := replaceFile(filepath.Join(d.Dir, currentFile), []byte(filepath.Base(final)+"\n")); err != nil {
		_ = os.RemoveAll(final)
		return InstallReport{}, err
	}
	d.cleanup()
	return rep, nil
}

// Cursors returns the cursors of the live database's manifest: per shard,
// the newest OSV modified time it reflects. A sync refuses a bundle that
// would move one back (fastvuln.ErrRollback).
func (d *DB) Cursors() (map[string]time.Time, error) {
	dir, err := d.current()
	if err != nil {
		return nil, err
	}
	m, err := fst.ReadDirManifest(dir)
	if err != nil {
		return nil, err
	}
	return m.Cursors, nil
}

// Update rewrites the live database's state (a sync that found the bundle
// unchanged but its pointer newer).
func (d *DB) Update(fn func(*State)) (*State, error) {
	dir, err := d.current()
	if err != nil {
		return nil, err
	}
	st, err := readState(dir)
	if err != nil {
		return nil, err
	}
	fn(st)
	if err := writeState(dir, st); err != nil {
		return nil, err
	}
	return st, nil
}

// Engine opens the live database for lookups (memory-mapped, no refresh).
// ecosystems empty maps every ecosystem. Close the engine when done.
func (d *DB) Engine(ecosystems []string, logger *slog.Logger) (*vulndb.Engine, *State, error) {
	snap, err := d.Snapshot()
	if err != nil {
		return nil, nil, err
	}
	e, err := snap.Engine(ecosystems, logger)
	if err != nil {
		return nil, nil, err
	}
	return e, snap.State, nil
}

// Snapshot is one installed database: its state and the files it describes,
// read from the same directory. A Sync meanwhile swaps CURRENT but leaves
// this directory for cleanupGrace.
type Snapshot struct {
	State *State
	dir   string
}

// Directory is the data directory of this snapshot, not the cache root.
func (s *Snapshot) Directory() string { return s.dir }

// Snapshot resolves the live database once, or returns ErrMissing.
func (d *DB) Snapshot() (*Snapshot, error) {
	dir, err := d.current()
	if err != nil {
		return nil, err
	}
	st, err := readState(dir)
	if err != nil {
		return nil, err
	}
	return &Snapshot{State: st, dir: dir}, nil
}

// Engine opens this snapshot's files for lookups (memory-mapped).
// ecosystems empty maps every ecosystem. Close the engine when done.
func (s *Snapshot) Engine(ecosystems []string, logger *slog.Logger) (*vulndb.Engine, error) {
	return vulndb.OpenDir(s.dir, vulndb.DirOptions{Ecosystems: ecosystems, Logger: logger})
}

// Verify checks the manifest against the live state and every file against
// the manifest. This checks disk consistency, not origin authenticity.
func (d *DB) Verify() error {
	snapshot, err := d.Snapshot()
	if err != nil {
		return err
	}
	if err := snapshot.Verify(); err != nil {
		return err
	}
	st := snapshot.State
	limit := d.now().Add(clockSkew)
	for _, field := range []struct {
		name string
		at   time.Time
	}{
		{"built_at", st.BuiltAt}, {"verified_at", st.VerifiedAt},
		{"checked_at", st.CheckedAt}, {"failed_at", st.FailedAt},
	} {
		if field.at.After(limit) {
			return fmt.Errorf("localdb: %s is in the future", field.name)
		}
	}
	return nil
}

// Verify checks the files against the same manifest and state the reader pinned.
func (s *Snapshot) Verify() error {
	sha, err := manifestHash(s.dir)
	if err != nil {
		return err
	}
	if sha != s.State.BundleSha256 {
		return errors.New("localdb: manifest sha256 does not match state")
	}
	return fst.VerifyDir(s.dir)
}

// Readable reports whether this build reads the live database's manifest:
// after a bundle format change the database on disk is in the old format,
// and a sync must replace it rather than skip or confirm it.
func (d *DB) Readable() error {
	dir, err := d.current()
	if err != nil {
		return err
	}
	body, err := os.ReadFile(filepath.Join(dir, fst.ManifestPath))
	if err != nil {
		return fmt.Errorf("localdb: %w", err)
	}
	_, err = fst.ParseManifest(body)
	return err
}

func manifestHash(dir string) (string, error) {
	body, err := os.ReadFile(filepath.Join(dir, fst.ManifestPath))
	if err != nil {
		return "", fmt.Errorf("localdb: %w", err)
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

func writeState(dir string, st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("localdb: %w", err)
	}
	return replaceFile(filepath.Join(dir, stateFile), append(b, '\n'))
}

// replaceFile writes path atomically: a temporary file in the same directory,
// synced, then renamed over it.
func replaceFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return fmt.Errorf("localdb: %w", err)
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("localdb: write %s: %w", path, err)
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir makes the renames in dir durable, so a crash right after a swap
// does not bring the previous CURRENT back. Best effort: Windows cannot
// sync a directory, and the rename itself already happened.
func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

// cleanup removes data directories and temporaries other than the live one,
// once their mtime (for a replaced directory, when it was replaced) is older
// than cleanupGrace. Failures are left for the next sync.
func (d *DB) cleanup() {
	live, err := d.current()
	if err != nil {
		return
	}
	entries, err := os.ReadDir(d.Dir)
	if err != nil {
		return
	}
	cutoff := d.now().Add(-cleanupGrace)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, dataPrefix) && !strings.HasPrefix(name, ".tmp-") {
			continue
		}
		path := filepath.Join(d.Dir, name)
		if path == live {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		_ = os.RemoveAll(path)
	}
}

func isHex(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

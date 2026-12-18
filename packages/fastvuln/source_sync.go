package fastvuln

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

const (
	// MaxSourceDownloadBytes bounds bytes read from a feed before decoding.
	// Aikido's npm and PyPI pair is 12 MB (2026-12).
	MaxSourceDownloadBytes = 64 << 20
	// MaxSourceRecords bounds the number of records a feed can add to a build.
	// Aikido's pair holds about 165,000 MALWARE rows (2026-12).
	MaxSourceRecords = 500_000
	// DefaultSourceRecordChangeFactor tolerates normal churn while rejecting
	// a feed that looks truncated or unexpectedly inflated.
	DefaultSourceRecordChangeFactor = 2
	// Bump feedBuildRevision when SDK feed normalization, validation or
	// encoding changes the database produced from the same input.
	feedBuildRevision = "1"
)

// SourceSyncOptions configures a local feed sync.
type SourceSyncOptions struct {
	// MaxRecordChangeFactor bounds the ratio of the larger record count to
	// the smaller one, compared to the last installed feed. Zero uses
	// DefaultSourceRecordChangeFactor. One allows no change in count.
	MaxRecordChangeFactor int
	// ReplaceSource permits overwriting a database of another or unknown source.
	ReplaceSource bool
	// DecoderRevision identifies the caller's Feed.Records behavior. Change
	// it when the decoder changes how it interprets an unchanged body.
	DecoderRevision string
}

func checkSyncState(cur *localdb.State, readErr error, source string, replace bool) error {
	if readErr != nil && !errors.Is(readErr, localdb.ErrMissing) && !replace {
		return fmt.Errorf("cannot determine installed database source (use --replace-source to replace it): %w", readErr)
	}
	return checkSyncSource(cur, source, replace)
}

func checkSyncSource(cur *localdb.State, source string, replace bool) error {
	// Older stream bundles omitted the OSV source name.
	if cur != nil && !replace {
		have := cur.Source
		if have == "" {
			have = DefaultName
		}
		if have != source {
			return fmt.Errorf("database holds source %q, not %q (use --replace-source to replace it)", have, source)
		}
	}
	return nil
}

// SyncSource conditionally fetches a feed and installs it in the same
// format as a stream bundle. Open the DB with Options.Name set to the
// source's name. SyncResult.Bytes counts the feed body read.
// The OSV and Aikido names are reserved. Use Sync or SyncAikido instead.
func (db *DB) SyncSource(ctx context.Context, feed datasource.Feed, opts SourceSyncOptions) (*SyncResult, error) {
	name := feed.Source().Name
	if strings.EqualFold(name, DefaultName) || strings.EqualFold(name, AikidoName) {
		return nil, fmt.Errorf("sync source %q: source name is reserved", name)
	}
	if name != filepath.Base(db.Dir()) {
		return nil, fmt.Errorf("sync source %q: open a database named after the feed", name)
	}
	factor := opts.MaxRecordChangeFactor
	if factor == 0 {
		factor = DefaultSourceRecordChangeFactor
	}
	if factor < 1 {
		return nil, fmt.Errorf("sync source %q: record change factor must be positive", name)
	}
	unlock, err := db.local.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	origin := "feed:" + name
	snap, stateErr := db.local.Snapshot()
	var cur *localdb.State
	if snap != nil {
		cur = snap.State
	}
	if err := checkSyncState(cur, stateErr, name, opts.ReplaceSource); err != nil {
		return nil, err
	}
	resource := feed.ResourceURL()
	if resource == "" {
		return nil, fmt.Errorf("sync source %q: missing resource URL", name)
	}
	resourceSHA := sourceSHA([]byte(resource))
	revision := feedBuildRevision + "/" + opts.DecoderRevision
	var validator string
	var previousCounts map[string]int
	if cur != nil {
		previousCounts = cur.ShardRecordCounts
	}
	same := cur != nil && cur.Source == name && cur.Origin == origin
	reusable := same && cur.FeedBuildRevision == revision
	if reusable && cur.ResourceURLSha256 == resourceSHA {
		validator = cur.Validator
	}
	fail := func(err error) (*SyncResult, error) {
		err = fmt.Errorf("sync source %q: %w", name, err)
		if same && ctx.Err() == nil {
			_, _ = db.local.Update(func(s *localdb.State) {
				s.FailedAt, s.LastError = db.now().UTC(), err.Error()
			})
		}
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fetched, err := feed.Fetch(ctx, validator)
	var snapshotBroken bool
	if err == nil && fetched.NotModified && fetched.Body == nil && validator != "" && !db.feedSnapshotReusable(snap) {
		snapshotBroken = true
		validator = ""
		fetched, err = feed.Fetch(ctx, "")
	}
	if fetched.Body != nil {
		defer fetched.Body.Close()
	}
	if err != nil {
		return fail(err)
	}
	if fetched.NotModified {
		if validator == "" || fetched.Body != nil {
			return fail(fmt.Errorf("invalid not-modified response"))
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		now := db.now().UTC()
		st, err := db.local.Update(func(s *localdb.State) {
			s.VerifiedAt, s.CheckedAt = now, now
			s.FailedAt, s.LastError = time.Time{}, ""
		})
		return &SyncResult{Outcome: SyncUnchanged, State: st}, err
	}
	if fetched.Body == nil {
		return fail(fmt.Errorf("missing feed body"))
	}
	body, err := io.ReadAll(io.LimitReader(fetched.Body, MaxSourceDownloadBytes+1))
	if err != nil {
		return fail(err)
	}
	if len(body) > MaxSourceDownloadBytes {
		return fail(fmt.Errorf("download exceeds %d bytes", MaxSourceDownloadBytes))
	}
	fetchedAt := db.now().UTC()
	bodySHA := sourceSHA(body)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if reusable && bodySHA == cur.BodySha256 && !snapshotBroken && db.feedSnapshotReusable(snap) {
		st, err := db.local.Update(func(s *localdb.State) {
			s.ResourceURLSha256, s.Validator = resourceSHA, fetched.Validator
			s.FetchedAt, s.VerifiedAt, s.CheckedAt = fetchedAt, fetchedAt, fetchedAt
			s.FailedAt, s.LastError = time.Time{}, ""
		})
		return &SyncResult{Outcome: SyncUnchanged, State: st, Bytes: int64(len(body))}, err
	}
	if cur != nil && cur.RecordCount > 0 && (len(previousCounts) == 0 || cur.FeedBuildRevision == "") {
		// Pre-revision counts can include duplicate singleton intervals.
		previousCounts, err = legacyFeedCounts(ctx, snap)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			db.logger.Warn("skipping feed drift check: unreadable installed baseline", "source", name, "err", err)
		}
	}
	bundle, counts, err := buildSourceBundle(ctx, feed, body, name, fetchedAt, previousCounts, factor)
	if err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := db.now().UTC()
	var count int
	for _, n := range counts {
		count += n
	}
	st := localdb.State{
		Origin: origin, Validator: fetched.Validator, FetchedAt: fetchedAt,
		RecordCount: count, ShardRecordCounts: counts, VerifiedAt: now, CheckedAt: now,
		ResourceURLSha256: resourceSHA, BodySha256: bodySHA, FeedBuildRevision: revision,
	}
	if err := db.local.Install(bundle, st, sourceSHA(bundle)); err != nil {
		return fail(err)
	}
	installed, err := db.local.State()
	return &SyncResult{Outcome: SyncInstalled, State: installed, Bytes: int64(len(body))}, err
}

func sourceSHA(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func (db *DB) feedSnapshotReusable(snap *localdb.Snapshot) bool {
	if err := fst.VerifyDir(snap.Directory()); err != nil {
		return false
	}
	engine, err := snap.Engine(nil, db.logger)
	return err == nil && engine.Close() == nil
}

func buildSourceBundle(ctx context.Context, feed datasource.Feed, body []byte, name string, builtAt time.Time, previousCounts map[string]int, factor int) ([]byte, map[string]int, error) {
	return buildFeedBundle(ctx, func(yield func(datasource.Record) error) error {
		return feed.Records(bytes.NewReader(body), yield)
	}, name, builtAt, previousCounts, factor)
}

func buildFeedBundle(ctx context.Context, records func(func(datasource.Record) error) error, name string, builtAt time.Time, previousCounts map[string]int, factor int) ([]byte, map[string]int, error) {
	rec := events.FromContext(ctx)
	byShard := map[string][]fst.ExtractedRange{}
	metadata := map[string]*fst.AdvisoryMeta{}
	packages := map[sourcePackage]*feedPackageStats{}
	count := 0
	err := records(func(r datasource.Record) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, err := sourceRange(r)
		if err != nil {
			return fmt.Errorf("record %d: %w", count+1, err)
		}
		count++
		if count > MaxSourceRecords {
			return fmt.Errorf("record count exceeds %d", MaxSourceRecords)
		}
		pkg := sourcePackage{r.Ecosystem, entry.Pkg}
		stats := packages[pkg]
		if stats == nil {
			stats = &feedPackageStats{ids: map[string]struct{}{}}
			packages[pkg] = stats
		}
		if err := stats.add(entry); err != nil {
			return fmt.Errorf("record %d: %s %q: %w", count, r.Ecosystem, entry.Pkg, err)
		}
		// All ranges of one advisory share one kind in the bundle.
		meta, ok := metadata[r.ID]
		if !ok {
			meta = &fst.AdvisoryMeta{Kind: r.Kind}
			metadata[r.ID] = meta
		} else if meta.Kind != r.Kind {
			return fmt.Errorf("record %d: conflicting kinds for %q", count, r.ID)
		}
		entry.Meta = meta
		byShard[r.Ecosystem] = append(byShard[r.Ecosystem], entry)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if count == 0 {
		return nil, nil, fmt.Errorf("feed contains no records")
	}
	counts := map[string]int{}
	for pkg, stats := range packages {
		counts[pkg.ecosystem] += stats.distinctTargets(pkg.ecosystem)
	}
	if err := checkFeedDrift(previousCounts, counts, factor); err != nil {
		return nil, nil, err
	}

	manifest := &fst.Manifest{Source: name, BuiltAt: builtAt}
	results := make([]*fst.BuildShardResult, 0, len(byShard))
	for ecosystem, records := range byShard {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		sp := rec.Start(events.SpanBuildFST)
		data, err := fst.BuildShardFromRanges(ecosystem, records)
		rec.Set(sp, events.Ecosystem(ecosystem), events.Int(events.AttrRecords, len(records)))
		rec.End(sp)
		if err != nil {
			return nil, nil, fmt.Errorf("build %s: %w", ecosystem, err)
		}
		manifest.Shards = append(manifest.Shards, ecosystem)
		results = append(results, &fst.BuildShardResult{Shard: ecosystem, Data: data})
	}
	var bundle bytes.Buffer
	sp := rec.Start(events.SpanBuildPack)
	err = fst.PackBundleFromResults(&bundle, manifest, results)
	rec.Set(sp, events.Int(events.AttrBytes, bundle.Len()), events.Int(events.AttrEcosystems, len(results)))
	rec.End(sp)
	if err != nil {
		return nil, nil, err
	}
	return bundle.Bytes(), counts, nil
}

func sourceRange(r datasource.Record) (fst.ExtractedRange, error) {
	var entry fst.ExtractedRange
	if !fst.SupportedShard(r.Ecosystem) {
		return entry, fmt.Errorf("unsupported ecosystem %q", r.Ecosystem)
	}
	if err := validateFeedName(r.Ecosystem, r.Name); err != nil {
		return entry, err
	}
	entry.Pkg, entry.Adv = fst.NormalizePkg(r.Ecosystem, r.Name), r.ID
	if strings.TrimSpace(entry.Pkg) == "" || strings.TrimSpace(entry.Adv) == "" {
		return entry, fmt.Errorf("package name and id are required")
	}
	if r.Kind != fst.KindVuln && r.Kind != fst.KindMalware {
		return entry, fmt.Errorf("invalid advisory kind %d", r.Kind)
	}
	switch {
	case r.Version != "" && !r.AllVersions && r.Range == nil:
		if len(r.Version) > maxFeedVersion {
			return entry, fmt.Errorf("version exceeds %d bytes", maxFeedVersion)
		}
		entry.Intro, entry.Kind = r.Version, fst.KindPoint
		if _, ok := parseFeedVersion(r.Ecosystem, r.Version); !ok {
			return entry, fmt.Errorf("invalid exact version %q", r.Version)
		}
		if err := validateFeedRelease(r.Ecosystem, entry.Pkg, r.Version); err != nil {
			return entry, err
		}
	case r.AllVersions && r.Version == "" && r.Range == nil:
		entry.Kind = fst.KindFixedExclusive
	case r.Range != nil && !r.AllVersions && r.Version == "":
		entry.Intro, entry.Fixed = r.Range.Introduced, r.Range.End
		entry.Kind = fst.KindFixedExclusive
		if r.Range.EndInclusive {
			entry.Kind = fst.KindLastAffected
		}
		if max(len(entry.Intro), len(entry.Fixed)) > maxFeedVersion {
			return entry, fmt.Errorf("version exceeds %d bytes", maxFeedVersion)
		}
		if (entry.Intro == "" || entry.Intro == "0") && entry.Fixed == "0" && entry.Kind == fst.KindFixedExclusive {
			return entry, fmt.Errorf("empty range %q to %q", entry.Intro, entry.Fixed)
		}
		lo, loOK := parseFeedVersion(r.Ecosystem, entry.Intro)
		hi, hiOK := parseFeedVersion(r.Ecosystem, entry.Fixed)
		boundedBelow := entry.Intro != "" && entry.Intro != "0"
		if boundedBelow && !loOK || entry.Fixed != "" && !hiOK {
			return entry, fmt.Errorf("invalid range bounds %q to %q", entry.Intro, entry.Fixed)
		}
		empty := boundedBelow && hiOK && (hi.Less(lo) || entry.Kind == fst.KindFixedExclusive && hi.Equal(lo))
		if !boundedBelow && hiOK && r.Ecosystem == "npm" && entry.Kind == fst.KindFixedExclusive {
			// A numeric zero is the lowest possible SemVer prerelease.
			minimum, _ := fst.ParseVersion("npm", "0.0.0-0")
			empty = !minimum.Less(hi)
		}
		if empty {
			return entry, fmt.Errorf("empty range %q to %q", entry.Intro, entry.Fixed)
		}
	default:
		return entry, fmt.Errorf("set exactly one of version, all versions, or range")
	}
	return entry, nil
}

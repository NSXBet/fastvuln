package fastvuln

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

const (
	// MaxSourceDownloadBytes bounds bytes read from a feed before decoding.
	MaxSourceDownloadBytes = 16 << 20
	// MaxSourceRecords bounds the number of records a feed can add to a build.
	MaxSourceRecords = 100_000
	// DefaultSourceRecordChangeFactor tolerates normal churn while rejecting
	// a feed that looks truncated or unexpectedly inflated.
	DefaultSourceRecordChangeFactor = 2
)

// SourceSyncOptions configures a local feed sync.
type SourceSyncOptions struct {
	// MaxRecordChangeFactor bounds the ratio of the larger record count to
	// the smaller one, compared to the last installed feed. Zero uses
	// DefaultSourceRecordChangeFactor. One allows no change in count.
	MaxRecordChangeFactor int
}

// SyncSource conditionally fetches a feed and installs it in the same
// format as a stream bundle. Open the DB with Options.Name set to the
// source's name. SyncResult.Bytes counts the feed body read.
// Use Sync for the default OSV stream.
func (db *DB) SyncSource(ctx context.Context, feed datasource.Feed, opts SourceSyncOptions) (*SyncResult, error) {
	name := feed.Source().Name
	if name != filepath.Base(db.Dir()) || strings.EqualFold(name, DefaultName) {
		return nil, fmt.Errorf("sync source %q: open a database named after the feed (not %q)", name, DefaultName)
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
	cur, _ := db.local.State()
	var validator string
	var previousCount int
	same := cur != nil && cur.Origin == origin
	if same {
		validator, previousCount = cur.Validator, cur.RecordCount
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
	bundle, count, err := buildSourceBundle(ctx, feed, body, name, fetchedAt, previousCount, factor)
	if err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := db.now().UTC()
	st := localdb.State{
		Origin: origin, Validator: fetched.Validator, FetchedAt: fetchedAt,
		RecordCount: count, VerifiedAt: now, CheckedAt: now,
	}
	sum := sha256.Sum256(bundle)
	if err := db.local.Install(bundle, st, hex.EncodeToString(sum[:])); err != nil {
		return fail(err)
	}
	installed, err := db.local.State()
	return &SyncResult{Outcome: SyncInstalled, State: installed, Bytes: int64(len(body))}, err
}

func buildSourceBundle(ctx context.Context, feed datasource.Feed, body []byte, name string, builtAt time.Time, previousCount, factor int) ([]byte, int, error) {
	byShard := map[string][]fst.ExtractedRange{}
	metadata := map[string]*fst.AdvisoryMeta{}
	count := 0
	err := feed.Records(bytes.NewReader(body), func(r datasource.Record) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		count++
		if count > MaxSourceRecords {
			return fmt.Errorf("record count exceeds %d", MaxSourceRecords)
		}
		entry, err := sourceRange(r)
		if err != nil {
			return fmt.Errorf("record %d: %w", count, err)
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
		return nil, 0, err
	}
	if count == 0 {
		return nil, 0, fmt.Errorf("feed contains no records")
	}
	// Compare the ratio without multiplying by an arbitrary caller limit.
	if previousCount > 0 && (max(count, previousCount)-1)/min(count, previousCount) >= factor {
		return nil, 0, fmt.Errorf("record count changed from %d to %d (limit factor %d)", previousCount, count, factor)
	}

	manifest := &fst.Manifest{Source: name, BuiltAt: builtAt}
	results := make([]*fst.BuildShardResult, 0, len(byShard))
	for ecosystem, records := range byShard {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		data, err := fst.BuildShardFromRanges(ecosystem, records)
		if err != nil {
			return nil, 0, fmt.Errorf("build %s: %w", ecosystem, err)
		}
		manifest.Shards = append(manifest.Shards, ecosystem)
		results = append(results, &fst.BuildShardResult{Shard: ecosystem, Data: data})
	}
	var bundle bytes.Buffer
	if err := fst.PackBundleFromResults(&bundle, manifest, results); err != nil {
		return nil, 0, err
	}
	return bundle.Bytes(), count, nil
}

func sourceRange(r datasource.Record) (fst.ExtractedRange, error) {
	var entry fst.ExtractedRange
	if !fst.SupportedShard(r.Ecosystem) {
		return entry, fmt.Errorf("unsupported ecosystem %q", r.Ecosystem)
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
		entry.Intro, entry.Kind = r.Version, fst.KindPoint
		if _, ok := fst.ParseVersion(r.Ecosystem, r.Version); !ok {
			return entry, fmt.Errorf("invalid exact version %q", r.Version)
		}
	case r.AllVersions && r.Version == "" && r.Range == nil:
		entry.Kind = fst.KindFixedExclusive
	case r.Range != nil && !r.AllVersions && r.Version == "":
		entry.Intro, entry.Fixed = r.Range.Introduced, r.Range.End
		entry.Kind = fst.KindFixedExclusive
		if r.Range.EndInclusive {
			entry.Kind = fst.KindLastAffected
		}
		lo, loOK := fst.ParseVersion(r.Ecosystem, entry.Intro)
		hi, hiOK := fst.ParseVersion(r.Ecosystem, entry.Fixed)
		boundedBelow := entry.Intro != "" && entry.Intro != "0"
		if boundedBelow && !loOK || entry.Fixed != "" && !hiOK {
			return entry, fmt.Errorf("invalid range bounds %q to %q", entry.Intro, entry.Fixed)
		}
		if boundedBelow && hiOK && (hi.Less(lo) || entry.Kind == fst.KindFixedExclusive && hi.Equal(lo)) {
			return entry, fmt.Errorf("empty range %q to %q", entry.Intro, entry.Fixed)
		}
	default:
		return entry, fmt.Errorf("set exactly one of version, all versions, or range")
	}
	return entry, nil
}

package fastvuln

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

const (
	AikidoName            = "aikido"
	AikidoFindingID       = "AIKIDO-MALWARE"
	AikidoPage            = "https://malware-list.aikido.dev/"
	aikidoRevision        = feedBuildRevision + "/aikido-1"
	maxNewAikidoWildcards = 50
)

var aikidoSource = datasource.Source{
	Name:            AikidoName,
	Redistributable: false,
	Terms:           "Described as commercially licensed, with no written licence. Do not redistribute.",
}

// Aikido provides the two resources of a local-only malware database.
// The zero value uses the public feed.
type Aikido struct {
	BaseURL string
	Client  *http.Client
}

type aikidoResource struct {
	eco string
	datasource.HTTPResource
}

func (a Aikido) resources() [2]aikidoResource {
	base := strings.TrimRight(a.BaseURL, "/")
	if base == "" {
		base = strings.TrimRight(AikidoPage, "/")
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	return [2]aikidoResource{
		{"npm", datasource.HTTPResource{URL: base + "/malware_predictions.json", Client: client}},
		{"PyPI", datasource.HTTPResource{URL: base + "/malware_pypi.json", Client: client}},
	}
}

func (a Aikido) matches(st *localdb.State) bool {
	if st == nil || st.Source != aikidoSource.Name || st.Origin != "feed:"+aikidoSource.Name ||
		st.FeedBuildRevision != aikidoRevision || len(st.FeedResources) != 2 ||
		!slices.Equal(st.Shards, []string{"PyPI", "npm"}) {
		return false
	}
	for _, r := range a.resources() {
		res, ok := st.FeedResources[sourceSHA([]byte(r.URL))]
		sum, err := hex.DecodeString(res.BodySHA256)
		if !ok || err != nil || len(sum) != 32 || res.DroppedRows < 0 {
			return false
		}
	}
	return true
}

func verifyAikido(snap *localdb.Snapshot) error {
	if err := snap.Verify(); err != nil {
		return err
	}
	m, err := fst.ReadDirManifest(snap.Directory())
	if err != nil {
		return err
	}
	if m.Source != aikidoSource.Name || !slices.Equal(m.Shards, snap.State.Shards) {
		return errors.New("Aikido manifest source or shard mismatch")
	}
	return nil
}

// VerifyAikido checks the installed pair's identity and files without polling.
func (db *DB) VerifyAikido(a Aikido) error {
	_, err := db.AikidoState(a)
	return err
}

// AikidoState reports the state of a local pair only after verifying it.
func (db *DB) AikidoState(a Aikido) (*localdb.State, error) {
	snap, err := db.local.Snapshot()
	if err != nil {
		return nil, aikidoSnapshotError(db.local, err)
	}
	if !a.matches(snap.State) {
		return nil, errors.New("Aikido resource or decoder revision mismatch")
	}
	if err := verifyAikido(snap); err != nil {
		return nil, err
	}
	return snap.State, nil
}

func aikidoSnapshotError(db *localdb.DB, err error) error {
	if errors.Is(err, localdb.ErrMissing) {
		if attempt, readErr := db.FeedFailure(); readErr == nil && !attempt.At.IsZero() {
			return errors.New(attempt.Message)
		}
	}
	return err
}

// SyncAikido installs both Aikido resources as one snapshot. A partial
// refresh must not commit either resource's validator or freshness.
func (db *DB) SyncAikido(ctx context.Context, a Aikido, opts SyncOptions) (result *SyncResult, syncErr error) {
	rec := events.FromContext(ctx)
	source := rec.Start(events.SpanSyncSource)
	defer func() { endSyncSource(rec, source, events.ValueAikido, result, syncErr) }()
	if filepath.Base(db.Dir()) != aikidoSource.Name {
		return nil, errors.New("open the aikido database before syncing Aikido")
	}
	unlock, err := db.local.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer func() { db.finishSync(result, syncErr) }()

	snap, stateErr := db.local.Snapshot()
	var st *localdb.State
	if snap != nil {
		st = snap.State
	}
	if err := checkSyncState(st, stateErr, aikidoSource.Name, opts.ReplaceSource); err != nil {
		return nil, err
	}
	if opts.MinInterval > 0 && !opts.Force && !opts.Revalidate && a.matches(st) {
		now := db.now()
		if !st.FailedAt.IsZero() && now.Sub(st.FailedAt) < min(opts.MinInterval, 5*time.Minute) {
			return nil, fmt.Errorf("%w: %s", ErrSyncBackoff, st.LastError)
		}
		if st.FailedAt.IsZero() && now.Sub(st.CheckedAt) < opts.MinInterval && verifyAikidoForSync(rec, snap) == nil {
			return &SyncResult{Outcome: SyncSkipped, State: st}, nil
		}
	}
	if errors.Is(stateErr, localdb.ErrMissing) && opts.MinInterval > 0 && !opts.Force && !opts.Revalidate {
		if attempt, err := db.local.FeedFailure(); err == nil && !attempt.At.IsZero() &&
			db.now().Sub(attempt.At) < min(opts.MinInterval, 5*time.Minute) {
			return nil, fmt.Errorf("%w: %s", ErrSyncBackoff, attempt.Message)
		}
	}
	fail := func(err error) (*SyncResult, error) {
		if st != nil && st.Source == aikidoSource.Name {
			_, _ = db.local.Update(func(s *localdb.State) {
				s.FailedAt, s.LastError = db.now().UTC(), err.Error()
			})
		} else if errors.Is(stateErr, localdb.ErrMissing) {
			_ = db.local.WriteFeedFailure(localdb.FeedFailure{At: db.now().UTC(), Message: "last sync failed before installing a pair"})
		}
		return nil, err
	}
	return db.syncAikidoPair(ctx, a, snap, opts.Force, fail)
}

func verifyAikidoForSync(rec *events.Recorder, snap *localdb.Snapshot) error {
	sp := rec.Start(events.SpanSyncVerify)
	defer rec.End(sp)
	rec.Set(sp, events.Int(events.AttrEcosystems, len(snap.State.Shards)))
	return verifyAikido(snap)
}

func (db *DB) syncAikidoPair(ctx context.Context, a Aikido, snap *localdb.Snapshot, force bool, fail func(error) (*SyncResult, error)) (*SyncResult, error) {
	rec := events.FromContext(ctx)
	verified := snap != nil && snap.State.Source == aikidoSource.Name && verifyAikidoForSync(rec, snap) == nil
	reusable := verified && a.matches(snap.State) && !force
	resources := a.resources()
	var bodies [2][]byte
	var stamps [2]localdb.FeedResourceState
	var downloaded int
	fetch := func(i int, validator string) error {
		r := resources[i]
		sp := rec.Start(events.SpanSyncFetch)
		defer rec.End(sp)
		rec.Set(sp, events.Ecosystem(r.eco))
		result, err := r.Fetch(ctx, validator)
		if err != nil {
			return fmt.Errorf("%s resource: %w", r.eco, err)
		}
		if result.NotModified {
			rec.Set(sp, events.Enum(events.AttrStatus, events.ValueHTTP304),
				events.Int(events.AttrBytes, 0), events.Int(events.AttrFiles, 0))
			return nil
		}
		defer result.Body.Close()
		body, err := io.ReadAll(io.LimitReader(result.Body, int64(MaxSourceDownloadBytes-downloaded+1)))
		files := 0
		if err == nil {
			files = 1
		}
		rec.Set(sp, events.Enum(events.AttrStatus, events.ValueHTTP200),
			events.Int(events.AttrBytes, len(body)), events.Int(events.AttrFiles, files))
		if err != nil {
			return fmt.Errorf("%s resource: read body: %w", r.eco, err)
		}
		downloaded += len(body)
		if downloaded > MaxSourceDownloadBytes {
			return fmt.Errorf("%s resource: pair exceeds %d bytes", r.eco, MaxSourceDownloadBytes)
		}
		bodies[i] = body
		stamps[i] = localdb.FeedResourceState{Validator: result.Validator, BodySHA256: sourceSHA(body)}
		return nil
	}
	for i, r := range resources {
		var validator string
		if reusable {
			validator = snap.State.FeedResources[sourceSHA([]byte(r.URL))].Validator
		}
		if err := fetch(i, validator); err != nil {
			return fail(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	unchanged := reusable
	if reusable {
		for i, r := range resources {
			if bodies[i] != nil && stamps[i].BodySHA256 != snap.State.FeedResources[sourceSHA([]byte(r.URL))].BodySHA256 {
				unchanged = false
				break
			}
		}
	}
	if unchanged {
		now := db.now().UTC()
		st, err := db.local.Update(func(s *localdb.State) {
			for i, r := range resources {
				if bodies[i] != nil {
					key := sourceSHA([]byte(r.URL))
					stamps[i].DroppedRows = s.FeedResources[key].DroppedRows
					s.FeedResources[key] = stamps[i]
					s.FetchedAt = now
				}
			}
			s.VerifiedAt, s.CheckedAt = now, now
			s.FailedAt, s.LastError = time.Time{}, ""
		})
		return &SyncResult{Outcome: SyncUnchanged, State: st, Bytes: int64(downloaded)}, err
	}
	for i := range resources {
		if bodies[i] == nil {
			if err := fetch(i, ""); err != nil {
				return fail(err)
			}
		}
	}
	built := db.now().UTC()
	next := map[sourcePackage]*aikidoTarget{}
	rows := 0
	build := rec.Start(events.SpanSyncBuild)
	bundle, _, err := buildFeedBundle(ctx, func(yield func(datasource.Record) error) error {
		for i, r := range resources {
			read := rec.Start(events.SpanBuildRead)
			before := rows
			dropped, err := decodeAikido(ctx, bodies[i], r.eco, &rows, next, yield)
			rec.Set(read, events.Ecosystem(r.eco), events.Int(events.AttrBytes, len(bodies[i])),
				events.Int(events.AttrFiles, 1), events.Int(events.AttrRecords, rows-before))
			rec.End(read)
			if err != nil {
				return fmt.Errorf("%s resource: %w", r.eco, err)
			}
			stamps[i].DroppedRows = dropped
		}
		return nil
	}, aikidoSource.Name, built, nil, DefaultSourceRecordChangeFactor)
	rec.End(build)
	if err != nil {
		return fail(err)
	}
	var previous map[sourcePackage]*aikidoTarget
	if verified {
		previous, err = installedAikidoTargets(snap)
		if err != nil {
			return fail(err)
		}
	}
	counts, err := checkAikidoDrift(previous, next)
	if err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	now := db.now().UTC()
	state := localdb.State{
		Origin: "feed:" + aikidoSource.Name, FeedBuildRevision: aikidoRevision,
		FetchedAt: built, CheckedAt: now, VerifiedAt: now, ShardRecordCounts: counts,
		FeedResources: make(map[string]localdb.FeedResourceState, len(resources)),
	}
	for i, r := range resources {
		state.FeedResources[sourceSHA([]byte(r.URL))] = stamps[i]
	}
	for _, n := range counts {
		state.RecordCount += n
	}
	if err := db.local.InstallContext(ctx, bundle, state, sourceSHA(bundle)); err != nil {
		return fail(err)
	}
	_ = db.local.ClearFeedFailure()
	installed, err := db.local.State()
	return &SyncResult{Outcome: SyncInstalled, State: installed, Bytes: int64(downloaded)}, err
}

type aikidoTarget struct {
	all   bool
	exact []string
}

func addAikidoTarget(targets map[sourcePackage]*aikidoTarget, p sourcePackage, all bool, version string) {
	if targets[p] == nil {
		targets[p] = &aikidoTarget{}
	}
	t := targets[p]
	if all {
		t.all = true
	} else {
		t.exact = append(t.exact, version)
	}
}

func decodeAikido(ctx context.Context, body []byte, ecosystem string, rows *int, targets map[sourcePackage]*aikidoTarget, yield func(datasource.Record) error) (int, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return 0, errors.New("expected a JSON array")
	}
	dropped, accepted := 0, 0
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		// Raw rows need no own cap: each is decoded and dropped in turn, and
		// MaxSourceDownloadBytes already bounds how many a body can hold.
		var row *struct {
			Name    json.RawMessage `json:"package_name"`
			Version json.RawMessage `json:"version"`
			Reason  json.RawMessage `json:"reason"`
		}
		if err := dec.Decode(&row); err != nil || row == nil {
			return 0, fmt.Errorf("invalid JSON at row %d", dropped+accepted+1)
		}
		var reason string
		if json.Unmarshal(row.Reason, &reason) != nil || reason != "MALWARE" {
			dropped++
			continue
		}
		r := datasource.Record{Ecosystem: ecosystem, ID: AikidoFindingID, Kind: vulndb.KindMalware}
		if json.Unmarshal(row.Name, &r.Name) != nil || json.Unmarshal(row.Version, &r.Version) != nil {
			return 0, fmt.Errorf("invalid MALWARE row %d", dropped+accepted+1)
		}
		if r.Version == "*" {
			r.AllVersions, r.Version = true, ""
		}
		(*rows)++
		if *rows > MaxSourceRecords {
			return 0, fmt.Errorf("pair exceeds %d MALWARE rows", MaxSourceRecords)
		}
		if err := yield(r); err != nil {
			return 0, fmt.Errorf("invalid MALWARE row %d", dropped+accepted+1)
		}
		accepted++
		addAikidoTarget(targets, sourcePackage{ecosystem, fst.NormalizePkg(ecosystem, r.Name)}, r.AllVersions, r.Version)
	}
	if _, err := dec.Token(); err != nil {
		return 0, errors.New("unterminated JSON array")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return 0, errors.New("trailing data after JSON array")
	}
	if accepted == 0 {
		return 0, errors.New("no MALWARE rows")
	}
	return dropped, nil
}

func installedAikidoTargets(snap *localdb.Snapshot) (map[sourcePackage]*aikidoTarget, error) {
	targets := map[sourcePackage]*aikidoTarget{}
	m, err := fst.ReadDirManifest(snap.Directory())
	if err != nil {
		return nil, err
	}
	for _, eco := range m.Shards {
		rs, err := fst.ReadDirRanges(snap.Directory(), m, eco)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			addAikidoTarget(targets, sourcePackage{eco, r.Pkg}, r.Kind == fst.KindFixedExclusive && r.Intro == "" && r.Fixed == "", r.Intro)
		}
	}
	return targets, nil
}

func checkAikidoDrift(previous, next map[sourcePackage]*aikidoTarget) (map[string]int, error) {
	before, after := map[string]int{}, map[string]int{}
	newWildcards := 0
	for pkg, n := range next {
		p := previous[pkg]
		if n.all && (p == nil || !p.all) {
			newWildcards++
		}
		if p == nil {
			after[pkg.ecosystem] += aikidoCoverage(pkg.ecosystem, n, nil)
		} else {
			after[pkg.ecosystem] += aikidoCoverage(pkg.ecosystem, n, p.exact)
		}
	}
	for pkg, p := range previous {
		var exact []string
		if n := next[pkg]; n != nil {
			exact = n.exact
		}
		before[pkg.ecosystem] += aikidoCoverage(pkg.ecosystem, p, exact)
	}
	if previous != nil && newWildcards > maxNewAikidoWildcards {
		return nil, fmt.Errorf("new all-version blocks exceed %d", maxNewAikidoWildcards)
	}
	return after, checkFeedDrift(before, after, DefaultSourceRecordChangeFactor)
}

func aikidoCoverage(eco string, t *aikidoTarget, companion []string) int {
	stats := &feedPackageStats{}
	for _, v := range t.exact {
		stats.addTarget(fst.ExtractedRange{Intro: v, Kind: fst.KindPoint})
	}
	if t.all {
		for _, v := range companion {
			stats.addTarget(fst.ExtractedRange{Intro: v, Kind: fst.KindPoint})
		}
		return max(1, stats.distinctTargets(eco))
	}
	return stats.distinctTargets(eco)
}

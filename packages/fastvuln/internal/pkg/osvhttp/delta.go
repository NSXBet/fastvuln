package osvhttp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/osv"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/pkg/source"
	"github.com/NSXBet/fastvuln/packages/fastvuln/osvfetch"
)

// ErrEmptyModified means modified_id.csv had no rows: a broken export, not
// an ecosystem without changes.
var ErrEmptyModified = errors.New("osvhttp: modified_id.csv is empty")

// ModifiedRow is one entry in OSV's modified_id.csv.
type ModifiedRow struct {
	Modified time.Time
	ID       string
}

// ParseModified reads a modified_id.csv body and returns every row modified
// strictly after cursor, plus the newest timestamp in the file (or cursor,
// if newer). An empty file is ErrEmptyModified.
//
// Timestamps are compared as times, not strings: RFC 3339 strings with and
// without fractional seconds don't sort lexically ("…00.5Z" < "…00Z"), which
// silently skipped rows. The whole file is scanned rather than stopping at the
// first old row, so the result doesn't depend on OSV keeping the file sorted.
// A row that can't be parsed is an error — skipping it would lose an advisory.
func ParseModified(r io.Reader, cursor time.Time) ([]ModifiedRow, time.Time, error) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 256*1024)
	scanner.Buffer(buf, 1024*1024)

	var out []ModifiedRow
	newest := cursor
	rows := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		rows++
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			return nil, time.Time{}, fmt.Errorf("osvhttp: bad modified_id row: %q", line)
		}
		ts, err := time.Parse(time.RFC3339Nano, parts[0])
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("osvhttp: bad modified_id timestamp in %q: %w", line, err)
		}
		idPath := parts[1]
		if i := strings.LastIndex(idPath, "/"); i >= 0 {
			idPath = idPath[i+1:]
		}
		if ts.After(newest) {
			newest = ts
		}
		if !ts.After(cursor) {
			continue
		}
		out = append(out, ModifiedRow{Modified: ts, ID: idPath})
	}
	if err := scanner.Err(); err != nil {
		return nil, time.Time{}, err
	}
	// OSV's modified_id.csv lists every record of the ecosystem, so it is
	// never empty. An empty body is a broken or truncated export; reading it
	// as "nothing changed" would let the run renew verified_at on data that
	// is no longer being updated.
	if rows == 0 {
		return nil, time.Time{}, ErrEmptyModified
	}
	return out, newest, nil
}

// Delta fetches the modified_id.csv and returns IDs added/changed after
// cursor, plus the cursor to persist once they have all been applied.
func (s *Source) Delta(ctx context.Context, shard string, cursor time.Time) ([]string, time.Time, error) {
	body, err := s.fetcher().FetchModified(ctx, shard)
	if err != nil {
		if errors.Is(err, osvfetch.ErrNotModified) {
			return nil, cursor, nil
		}
		return nil, time.Time{}, err
	}
	rows, newest, err := ParseModified(strings.NewReader(string(body)), cursor)
	if err != nil {
		return nil, time.Time{}, err
	}
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, strings.TrimSuffix(r.ID, ".json"))
	}
	return ids, newest, nil
}

// FetchRecord downloads a single <shard>/<id>.json and returns the entries.
func (s *Source) FetchRecord(ctx context.Context, shard, id string) ([]source.Entry, error) {
	body, err := s.fetcher().FetchRecord(ctx, shard, id)
	if err != nil {
		return nil, err
	}
	rec, err := osv.Parse(body)
	if err != nil {
		return nil, fmt.Errorf("osvhttp: %s/%s: %w", shard, id, err)
	}
	out := make([]source.Entry, 0, len(rec.Affected))
	for _, aff := range rec.Affected {
		if aff.Package.Ecosystem != shard || aff.Package.Name == "" {
			continue
		}
		out = append(out, source.Entry{Shard: shard, Key: aff.Package.Name})
	}
	return out, nil
}

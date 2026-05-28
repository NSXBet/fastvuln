package osvhttp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/NSXBet/fastvuln/internal/pkg/osv"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
	"github.com/NSXBet/fastvuln/osvfetch"
)

// ModifiedRow is one entry in OSV's modified_id.csv.
type ModifiedRow struct {
	Cursor string
	ID     string
}

// ParseModified streams a modified_id.csv body and yields rows until cursor
// (the previously-seen timestamp) is encountered.
func ParseModified(r io.Reader, cursor string) ([]ModifiedRow, string, error) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 256*1024)
	scanner.Buffer(buf, 1024*1024)

	var out []ModifiedRow
	newest := ""
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			return nil, "", fmt.Errorf("osvhttp: bad modified_id row: %q", line)
		}
		ts, idPath := parts[0], parts[1]
		if i := strings.LastIndex(idPath, "/"); i >= 0 {
			idPath = idPath[i+1:]
		}
		if newest == "" {
			newest = ts
		}
		if cursor != "" && ts <= cursor {
			break
		}
		out = append(out, ModifiedRow{Cursor: ts, ID: idPath})
	}
	if err := scanner.Err(); err != nil {
		return nil, "", err
	}
	return out, newest, nil
}

// Delta fetches the modified_id.csv and returns IDs added/changed since cursor.
func (s *Source) Delta(ctx context.Context, shard, cursor string) ([]string, string, error) {
	body, err := s.fetcher().FetchModified(ctx, shard)
	if err != nil {
		if errors.Is(err, osvfetch.ErrNotModified) {
			return nil, cursor, nil
		}
		return nil, "", err
	}
	rows, newest, err := ParseModified(strings.NewReader(string(body)), cursor)
	if err != nil {
		return nil, "", err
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

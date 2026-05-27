package osvhttp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/NSXBet/fastvuln/internal/pkg/osv"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

// ModifiedRow is one entry in OSV's modified_id.csv. Files are sorted in
// reverse-chronological order (newest first).
type ModifiedRow struct {
	Cursor string // ISO timestamp; opaque token used to advance state
	ID     string // OSV ID, e.g. "GHSA-jf85-cpcp-j695"
}

// ParseModified streams a modified_id.csv body and yields rows until cursor
// (the previously-seen timestamp) is encountered. If cursor is "", every row
// is yielded. The first row's Cursor is the newest; callers should remember
// it as the next checkpoint.
//
// Returns (rows, newestCursor, err). newestCursor is the Cursor of the first
// row (or "" if no rows).
func ParseModified(r io.Reader, cursor string) ([]ModifiedRow, string, error) {
	scanner := bufio.NewScanner(r)
	// modified_id.csv lines can be long if IDs are large; bump the buffer.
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
		// Strip "<ecosystem>/" prefix from the id if present.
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

// Delta fetches <shard>/modified_id.csv and returns IDs added/changed since
// cursor, plus the new cursor (timestamp of the newest row).
func (s *Source) Delta(ctx context.Context, shard, cursor string) ([]string, string, error) {
	var lastErr error
	for _, base := range s.bases() {
		url := base + "/" + shard + "/modified_id.csv"
		body, err := s.doFetch(ctx, url)
		if err != nil {
			lastErr = err
			continue
		}
		rows, newest, err := ParseModified(strings.NewReader(string(body)), cursor)
		if err != nil {
			return nil, "", err
		}
		ids := make([]string, 0, len(rows))
		for _, r := range rows {
			id := r.ID
			id = strings.TrimSuffix(id, ".json")
			ids = append(ids, id)
		}
		return ids, newest, nil
	}
	return nil, "", lastErr
}

// FetchRecord downloads a single <shard>/<id>.json and returns the (shard, key)
// entries derived from its affected[] array.
func (s *Source) FetchRecord(ctx context.Context, shard, id string) ([]source.Entry, error) {
	var lastErr error
	for _, base := range s.bases() {
		url := base + "/" + shard + "/" + id + ".json"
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
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("osvhttp: %s: status %d", url, resp.StatusCode)
			continue
		}
		rec, err := osv.Parse(body)
		if err != nil {
			return nil, fmt.Errorf("osvhttp: %s: %w", url, err)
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
	return nil, lastErr
}

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

// A sync is recorded with what it really downloaded, and stats and the sync
// line show it: a sync after a delta moves two small files, not the bundle.
func TestSyncReportsWhatItDownloaded(t *testing.T) {
	now := time.Now()
	st := &localdb.State{Source: "stream", Origin: "oci://example", BundleSha256: strings.Repeat("ab", 32), Shards: []string{"npm"}, VerifiedAt: now}
	cases := []struct {
		name     string
		res      fastvuln.SyncResult
		line     string // part of the line `fastvuln sync` prints
		stats    string // part of the row `fastvuln stats` prints
		noDetail bool   // the line names no download
	}{
		{
			name:  "first sync",
			res:   fastvuln.SyncResult{Outcome: fastvuln.SyncInstalled, Bytes: 7_897_852, Files: 11},
			line:  "installed (downloaded 11 files, 7.9 MB; kept 0 unchanged)",
			stats: "   11      0      7.9 MB",
		},
		{
			name:  "sync after a delta",
			res:   fastvuln.SyncResult{Outcome: fastvuln.SyncInstalled, Bytes: 1193, Files: 2, Reused: 11},
			line:  "installed (downloaded 2 files, 1.2 kB; kept 11 unchanged)",
			stats: "    2     11      1.2 kB",
		},
		{
			name:     "nothing new",
			res:      fastvuln.SyncResult{Outcome: fastvuln.SyncUnchanged},
			line:     "up to date,",
			stats:    "    0      0         0 B",
			noDetail: true,
		},
		{
			name:     "built from OSV",
			res:      fastvuln.SyncResult{Outcome: fastvuln.SyncInstalled, Bytes: 23_757_312},
			line:     "installed,",
			stats:    "    0      0     23.8 MB",
			noDetail: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.res
			res.State = st
			line := describeSync(&res, now)
			if !strings.Contains(line, tc.line) || strings.Contains(line, "downloaded") == tc.noDetail {
				t.Errorf("sync line %q, want it to hold %q", line, tc.line)
			}
			ev := syncEvent("timer", now, &res, nil)
			if ev.Bytes != tc.res.Bytes || ev.Files != tc.res.Files || ev.Reused != tc.res.Reused {
				t.Errorf("event %+v does not carry %+v", ev, tc.res)
			}
			sum := summarize([]events.Event{ev}, time.Hour)
			if got := sum.Syncs[0]; got.Bytes != tc.res.Bytes || got.Files != tc.res.Files || got.Reused != tc.res.Reused {
				t.Errorf("summary %+v does not carry %+v", got, tc.res)
			}
			var out bytes.Buffer
			writeStats(&out, sum)
			if !strings.Contains(out.String(), tc.stats) {
				t.Errorf("stats, want %q in:\n%s", tc.stats, out.String())
			}
			if (downloadOf(&res) != nil) != (tc.res.Outcome == fastvuln.SyncInstalled) {
				t.Errorf("sync --json: downloaded = %+v for outcome %s", downloadOf(&res), tc.res.Outcome)
			}
		})
	}
}

// Command syncreplay replays a series of OSV changes through the real
// publisher and counts what simulated machines download (ADR-0016), to find
// how often a shard's base should be rebuilt.
//
//	go run ./bench/cmd/syncreplay -dir <bundle dir> -data <dir with npm.csv, PyPI.csv, pkgs.json> -policy A
//
// The series is, per shard, <shard>.csv (one "time,advisory id" line per
// advisory: its latest modification) and pkgs.json (advisory id to affected
// package names). Each 10-minute window with changes becomes one publish tick.
// For each shard the tick is a delta (fst.ApplyDeltaToResult) that adds one
// synthetic range, with a synthetic advisory id per real one, to each package
// the window's advisories name: the package names are the real ones, the
// ranges are not. Every tick is packed and published by stream.Store.Publish,
// so every byte comes from the real encoder and the real publish path.
//
// Machines sync by accounting over the pointer: a machine downloads the blob
// of each file whose sha256 it does not hold, as fastvuln.DB.Sync does.
// -verify runs the real Sync beside the accounting for two machines and stops
// on any difference in bytes, requests or files.
//
// Policies:
//
//	A                   a daily rebuild of every base with a delta layer, compaction at 2000 dirty packages
//	B                   no daily rebuild, compaction at 2000
//	C1000, C500, C250   as B with that threshold
//	D                   as B, and once a day the delta layer is sealed into an
//	                    immutable file and a new, small layer starts. The
//	                    format does not do this: it is simulated by accounting
//	                    over the files a machine would fetch.
//
// -single N skips the series: it applies the delta of cmd/syncbytes (N
// packages per shard) to the bundle and reports one sync, to compare with it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
)

const (
	slot        = 10 * time.Minute
	slotsPerDay = 144
	rebuildSlot = 12  // 02:00 UTC, the hour of the daily full build
	pointerPer  = 250 // bytes a pointer entry costs, for the files policy D adds
)

type policy struct {
	name      string
	threshold int
	rebuild   bool // a daily rebuild of every base with a delta layer
	seal      bool // a daily seal of the delta layer (accounting only)
}

func policyOf(name string) (policy, bool) {
	switch name {
	case "A":
		return policy{"A", 2000, true, false}, true
	case "B":
		return policy{"B", 2000, false, false}, true
	case "C1000":
		return policy{"C1000", 1000, false, false}, true
	case "C500":
		return policy{"C500", 500, false, false}, true
	case "C250":
		return policy{"C250", 250, false, false}, true
	case "D":
		return policy{"D", 2000, false, true}, true
	}
	return policy{}, false
}

func main() {
	dir := flag.String("dir", "", "the starting bundle, a bundle directory (a local database's db-… directory)")
	data := flag.String("data", "", "the series: <shard>.csv per shard and pkgs.json")
	pol := flag.String("policy", "A", "A, B, C1000, C500, C250 or D")
	start := flag.String("start", "2026-11-09", "first day of the series (UTC)")
	days := flag.Int("days", 30, "days to replay")
	verify := flag.Bool("verify", false, "run the real Sync beside the accounting for two machines and compare")
	single := flag.Int("single", 0, "instead of the series: the delta of cmd/syncbytes, this many packages per shard")
	flag.Parse()

	p, ok := policyOf(*pol)
	if !ok {
		fatal(fmt.Errorf("unknown policy %q", *pol))
	}
	if *dir == "" {
		fatal(fmt.Errorf("set -dir"))
	}
	began := time.Now()
	base, err := loadBundle(*dir)
	if err != nil {
		fatal(err)
	}
	ctx := context.Background()
	if *single > 0 {
		if err := runSingle(ctx, base, *single); err != nil {
			fatal(err)
		}
		return
	}
	startDay, err := time.Parse("2006-01-02", *start)
	if err != nil {
		fatal(err)
	}
	if *data == "" {
		fatal(fmt.Errorf("set -data"))
	}
	r := &replay{pol: p, start: startDay, days: *days, verify: *verify}
	if err := r.load(*data); err != nil {
		fatal(err)
	}
	if err := r.run(ctx, base); err != nil {
		fatal(err)
	}
	r.report(time.Since(began))
}

// chain is a bundle being published: the shards' data, the manifest, and the
// store that holds what was published.
type chain struct {
	m     *fst.Manifest
	res   map[string]*fst.BuildShardResult
	mem   *memStream
	st    *stream.Store
	ptr   *stream.Pointer
	dirty map[string]map[string]bool // shard -> packages in its delta layer
}

func newChain(bundle []byte) (*chain, error) {
	m, results, err := fst.UnpackBundleForUpdate(bytes.NewReader(bundle))
	if err != nil {
		return nil, err
	}
	mem := &memStream{blobs: map[string][]byte{}}
	c := &chain{m: m, res: map[string]*fst.BuildShardResult{}, mem: mem, st: &stream.Store{Backend: mem}, dirty: map[string]map[string]bool{}}
	for _, r := range results {
		c.res[r.Shard] = r
		c.dirty[r.Shard] = map[string]bool{}
	}
	return c, nil
}

// publish packs and publishes the chain; it returns what the publisher
// uploaded: new blobs and the pointer.
func (c *chain) publish(ctx context.Context) (int64, error) {
	results := make([]*fst.BuildShardResult, 0, len(c.res))
	for _, n := range c.m.Shards {
		results = append(results, c.res[n])
	}
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, c.m, results); err != nil {
		return 0, err
	}
	c.mem.uploaded = 0
	p, err := c.st.Publish(ctx, buf.Bytes(), stream.PublishOptions{})
	if err != nil {
		return 0, err
	}
	c.ptr = p
	return c.mem.uploaded + int64(len(c.mem.pointer)), nil
}

// apply applies one shard's delta and reports whether the base was rebuilt:
// when the delta layer reaches the threshold ApplyDelta compacts it.
func (c *chain) apply(shard string, ids []string, mod []fst.ExtractedRange, threshold int) (bool, error) {
	r, err := fst.ApplyDeltaToResult(c.res[shard], ids, mod, threshold)
	if err != nil {
		return false, err
	}
	c.res[shard] = r
	for _, x := range mod {
		c.dirty[shard][x.Pkg] = true
	}
	if len(c.dirty[shard]) >= threshold {
		c.dirty[shard] = map[string]bool{}
		return true, nil
	}
	return false, nil
}

// rangesSha is the sha256 of a shard's ranges.bin in the last pointer: it
// changes exactly when the base was rebuilt.
func (c *chain) rangesSha(shard string) string {
	for _, f := range c.ptr.Files {
		if f.Path == shard+"/ranges.bin" {
			return f.Sha256
		}
	}
	return ""
}

// sfile is one file of what a machine would fetch.
type sfile struct {
	path, sha string
	size      int64 // unpacked
	blob      int64 // stored size, 0 when the file has no blob
}

// snapshot is what a stream serves at one moment.
type snapshot struct {
	version      int
	pointerBytes int64
	files        []sfile
}

func (c *chain) snapshot(extra []sfile) snapshot {
	s := snapshot{version: c.mem.version, pointerBytes: int64(len(c.mem.pointer)) + int64(len(extra))*pointerPer}
	for _, f := range c.ptr.Files {
		sf := sfile{path: f.Path, sha: f.Sha256, size: f.Size}
		if f.Blob != nil {
			sf.blob = f.Blob.Size
		}
		s.files = append(s.files, sf)
	}
	s.files = append(s.files, extra...)
	return s
}

// machine is a consumer that syncs every `every` slots; every 0 is a machine
// that is new each day, at noon.
type machine struct {
	name  string
	every int
	held  map[string]string
	ver   int
	day   []dayStat
}

type dayStat struct {
	bytes, reqs, syncs, changed int64
}

// sync is what one sync costs: the pointer request, and when the pointer
// changed, its body and the blob of every file the machine does not hold.
func (m *machine) sync(s snapshot, cold bool) (bytes, reqs int64, files, reused int) {
	if !cold && m.ver == s.version {
		return 0, 1, 0, 0
	}
	reqs = 1
	bytes = s.pointerBytes
	next := make(map[string]string, len(s.files))
	for _, f := range s.files {
		next[f.path] = f.sha
		if f.blob == 0 { // an empty file: nothing to download
			if !cold && m.held[f.path] == f.sha {
				reused++
			}
			continue
		}
		if !cold && m.held[f.path] == f.sha {
			reused++
			continue
		}
		bytes += f.blob
		reqs++
		files++
	}
	m.held, m.ver = next, s.version
	return bytes, reqs, files, reused
}

// window is the change of one shard in one 10-minute window.
type window struct {
	ids []string
	mod []fst.ExtractedRange
}

type replay struct {
	pol    policy
	start  time.Time
	days   int
	verify bool

	shards  []string
	windows map[int]map[string]*window // tick slot -> shard
	skipped int                        // advisories without package names
	total   map[string]int             // advisories replayed per shard

	machines []*machine
	upload   []int64 // publisher bytes per day
	layerS   []int64 // delta layer stored bytes, per slot
	layerU   []int64 // delta layer unpacked bytes, per slot
	rebuilds map[string]int
	daily    int
	compacts int
	seals    int
	ticks    int
	maxRSS   int64
}

func (r *replay) load(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "pkgs.json"))
	if err != nil {
		return err
	}
	var pk map[string][2]json.RawMessage
	if err := json.Unmarshal(raw, &pk); err != nil {
		return err
	}
	r.windows = map[int]map[string]*window{}
	r.total = map[string]int{}
	end := r.start.AddDate(0, 0, r.days)
	for _, shard := range []string{"npm", "PyPI"} {
		csv, err := os.ReadFile(filepath.Join(dir, shard+".csv"))
		if err != nil {
			return err
		}
		r.shards = append(r.shards, shard)
		for _, line := range strings.Split(string(csv), "\n") {
			ts, id, ok := strings.Cut(strings.TrimSpace(line), ",")
			if !ok {
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, ts)
			if err != nil {
				return fmt.Errorf("%s: %q: %w", shard, line, err)
			}
			if t.Before(r.start) || !t.Before(end) {
				continue
			}
			var names []string
			entry, found := pk[shard+"/"+id]
			if !found || json.Unmarshal(entry[0], &names) != nil || len(names) == 0 {
				r.skipped++
				continue
			}
			tick := int(t.Sub(r.start)/slot) + 1
			ws := r.windows[tick]
			if ws == nil {
				ws = map[string]*window{}
				r.windows[tick] = ws
			}
			w := ws[shard]
			if w == nil {
				w = &window{}
				ws[shard] = w
			}
			adv := "REPLAY-" + id
			w.ids = append(w.ids, adv)
			for _, n := range names {
				w.mod = append(w.mod, fst.ExtractedRange{
					Pkg: n, Fixed: "99.0.0", Kind: fst.KindFixedExclusive, Adv: adv,
					Meta: &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityHigh},
				})
			}
			r.total[shard]++
		}
	}
	return nil
}

func (r *replay) run(ctx context.Context, base []byte) error {
	live, err := newChain(base) // policies A to C: the stream machines read; D: the truth for the base
	if err != nil {
		return err
	}
	var dc *chain // policy D: the stream machines read, with only the current layer
	sealed := map[string][]sfile{}
	baseOnly := map[string]*fst.BuildShardResult{}
	if r.pol.seal {
		if dc, err = newChain(base); err != nil {
			return err
		}
		for s, x := range dc.res {
			baseOnly[s] = x
		}
	}
	cursor0 := map[string]time.Time{}
	for s, c := range live.m.Cursors {
		cursor0[s] = c
	}
	built0 := live.m.BuiltAt

	if _, err := live.publish(ctx); err != nil {
		return err
	}
	if dc != nil {
		if _, err := dc.publish(ctx); err != nil {
			return err
		}
	}
	snap := func() snapshot {
		if dc == nil {
			return live.snapshot(nil)
		}
		var extra []sfile
		for _, s := range r.shards {
			extra = append(extra, sealed[s]...)
		}
		return dc.snapshot(extra)
	}
	served := live // what the machines read
	if dc != nil {
		served = dc
	}

	r.machines = []*machine{
		{name: "30 min", every: 3}, {name: "60 min", every: 6}, {name: "6 h", every: 36},
		{name: "1 day", every: slotsPerDay}, {name: "new each day"},
	}
	for _, m := range r.machines {
		m.day = make([]dayStat, r.days)
		m.sync(snap(), true)
	}
	r.upload = make([]int64, r.days)
	r.rebuilds = map[string]int{}

	var hourly *realMachine // -verify: the 60-minute machine, real
	if r.verify {
		if hourly, err = newRealMachine(); err != nil {
			return err
		}
		defer hourly.close()
		if _, err := hourly.sync(ctx, served.st); err != nil {
			return err
		}
	}

	for s := 1; s <= r.days*slotsPerDay; s++ {
		day := (s - 1) / slotsPerDay
		elapsed := time.Duration(s) * slot
		sealDue := s%slotsPerDay == rebuildSlot
		before := map[string]string{}
		for _, sh := range r.shards {
			before[sh] = live.rangesSha(sh)
		}
		rebuilt := map[string]bool{}

		// The daily full build: every base with a delta layer is rebuilt.
		if sealDue && r.pol.rebuild {
			for _, sh := range r.shards {
				if len(live.dirty[sh]) == 0 {
					continue
				}
				if _, err := live.apply(sh, []string{"REBUILD-noop"}, nil, 1); err != nil {
					return err
				}
				live.dirty[sh] = map[string]bool{}
				rebuilt[sh] = true
				r.rebuilds[sh]++
				r.daily++
			}
			if len(rebuilt) > 0 {
				live.m.BuiltAt = built0.Add(elapsed)
				up, err := live.publish(ctx)
				if err != nil {
					return err
				}
				r.upload[day] += up
			}
		}
		// The daily seal of the delta layer (policy D).
		if sealDue && r.pol.seal {
			for _, sh := range r.shards {
				if len(dc.dirty[sh]) == 0 {
					continue
				}
				r.seals++
				sf := layerFile(dc.ptr, sh)
				sf.path = fmt.Sprintf("%s/secondary-%03d.bin", sh, r.seals)
				sealed[sh] = append(sealed[sh], sf)
				dc.res[sh] = baseOnly[sh]
				dc.dirty[sh] = map[string]bool{}
			}
			up, err := dc.publish(ctx)
			if err != nil {
				return err
			}
			r.upload[day] += up
		}

		if ws := r.windows[s]; ws != nil {
			r.ticks++
			for _, sh := range r.shards {
				w := ws[sh]
				if w == nil {
					continue
				}
				cmp, err := live.apply(sh, w.ids, w.mod, r.pol.threshold)
				if err != nil {
					return err
				}
				live.m.SetCursor(sh, cursor0[sh].Add(elapsed))
				if cmp {
					rebuilt[sh] = true
					r.rebuilds[sh]++
					r.compacts++
				}
				if dc == nil {
					continue
				}
				if cmp {
					// The merged base holds the delta: the layers start again.
					baseOnly[sh] = live.res[sh]
					dc.res[sh] = live.res[sh]
					dc.dirty[sh] = map[string]bool{}
					sealed[sh] = nil
				} else if _, err := dc.apply(sh, w.ids, w.mod, 1<<30); err != nil {
					return err
				}
				dc.m.SetCursor(sh, cursor0[sh].Add(elapsed))
			}
			up, err := live.publish(ctx)
			if err != nil {
				return err
			}
			if dc != nil {
				if up, err = dc.publish(ctx); err != nil {
					return err
				}
			}
			r.upload[day] += up
		}
		for _, sh := range r.shards {
			if (live.rangesSha(sh) != before[sh]) != rebuilt[sh] {
				return fmt.Errorf("slot %d, %s: base rebuilt = %v by the replay, the published ranges.bin says otherwise", s, sh, rebuilt[sh])
			}
		}

		cur := snap()
		for _, m := range r.machines {
			var due bool
			if m.every == 0 {
				due = s%slotsPerDay == slotsPerDay/2
			} else {
				due = s%m.every == 0
			}
			if !due {
				continue
			}
			var rb, rq int64
			var rf, ru int
			var res *fastvuln.SyncResult
			var cold *realMachine
			switch {
			case hourly != nil && m.name == "60 min":
				c0 := served.mem.counts()
				if res, err = hourly.sync(ctx, served.st); err != nil {
					return err
				}
				rb, rq = served.mem.since(c0)
			case hourly != nil && m.every == 0:
				if cold, err = newRealMachine(); err != nil {
					return err
				}
				c0 := served.mem.counts()
				res, err = cold.sync(ctx, served.st)
				cold.close()
				if err != nil {
					return err
				}
				rb, rq = served.mem.since(c0)
			}
			b, q, f, u := m.sync(cur, m.every == 0)
			if res != nil {
				rf, ru = res.Files, res.Reused
				if b != rb || q != rq || f != rf || (m.every != 0 && u != ru) {
					return fmt.Errorf("slot %d, %s: accounting says %d B, %d requests, %d files, %d reused; the real Sync %d B, %d requests, %d files, %d reused",
						s, m.name, b, q, f, u, rb, rq, rf, ru)
				}
			}
			d := &m.day[day]
			d.bytes += b
			d.reqs += q
			d.syncs++
			if b > 0 {
				d.changed++
			}
		}

		var ls, lu int64
		for _, f := range cur.files {
			if strings.Contains(f.path, "/secondary") {
				ls += f.blob
				lu += f.size
			}
		}
		r.layerS = append(r.layerS, ls)
		r.layerU = append(r.layerU, lu)
	}
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) == nil {
		r.maxRSS = ru.Maxrss * 1024
	}
	return nil
}

// layerFile is the file of a shard's current delta layer in a pointer.
func layerFile(p *stream.Pointer, shard string) sfile {
	for _, f := range p.Files {
		if f.Path == shard+"/secondary.bin" {
			sf := sfile{sha: f.Sha256, size: f.Size}
			if f.Blob != nil {
				sf.blob = f.Blob.Size
			}
			return sf
		}
	}
	return sfile{}
}

func (r *replay) report(took time.Duration) {
	fmt.Printf("## Policy %s: compaction at %d, daily rebuild %v, daily seal %v\n\n", r.pol.name, r.pol.threshold, r.pol.rebuild, r.pol.seal)
	fmt.Printf("Series: %d days from %s; %d ticks with changes (of %d); advisories replayed npm %d, PyPI %d; %d without package names.\n\n",
		r.days, r.start.Format("2006-01-02"), r.ticks, r.days*slotsPerDay, r.total["npm"], r.total["PyPI"], r.skipped)
	fmt.Println("| Machine | Bytes/day median | p90 | max | 30-day total | Requests/day median | Requests total | Syncs that downloaded |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|---:|")
	for _, m := range r.machines {
		b, q := make([]int64, 0, len(m.day)), make([]int64, 0, len(m.day))
		var tb, tq, ch int64
		for _, d := range m.day {
			b = append(b, d.bytes)
			q = append(q, d.reqs)
			tb += d.bytes
			tq += d.reqs
			ch += d.changed
		}
		fmt.Printf("| %s | %s | %s | %s | %s | %d | %d | %d |\n", m.name, size(quant(b, .5)), size(quant(b, .9)), size(quant(b, 1)), size(tb), quant(q, .5), tq, ch)
	}
	fmt.Println()
	fmt.Printf("Delta layer, stored (all secondary files, both shards): median %s, max %s; unpacked: median %s, max %s.\n",
		size(quant(r.layerS, .5)), size(quant(r.layerS, 1)), size(quant(r.layerU, .5)), size(quant(r.layerU, 1)))
	fmt.Printf("Base rebuilds: %d (npm %d, PyPI %d): %d compactions, %d daily.\n", r.compacts+r.daily, r.rebuilds["npm"], r.rebuilds["PyPI"], r.compacts, r.daily)
	if r.pol.seal {
		fmt.Printf("Layers sealed: %d (pointer entries estimated at %d B each).\n", r.seals, pointerPer)
	}
	var tu int64
	for _, u := range r.upload {
		tu += u
	}
	fmt.Printf("Publisher upload per day: median %s, p90 %s, max %s, total %s.\n", size(quant(r.upload, .5)), size(quant(r.upload, .9)), size(quant(r.upload, 1)), size(tu))
	fmt.Printf("Replay took %s; peak memory (max RSS) %.0f MB.\n\n", took.Round(time.Second), float64(r.maxRSS)/1e6)
}

// quant is the p-quantile (0..1) of v, by interpolation.
func quant(v []int64, p float64) int64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]int64(nil), v...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	k := float64(len(s)-1) * p
	f := int(k)
	c := min(f+1, len(s)-1)
	return s[f] + int64(float64(s[c]-s[f])*(k-float64(f)))
}

func size(n int64) string {
	switch {
	case n >= 1e6:
		return fmt.Sprintf("%.2f MB", float64(n)/1e6)
	case n >= 1000:
		return fmt.Sprintf("%.1f kB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "syncreplay:", err)
	os.Exit(1)
}

// realMachine is a real database that syncs with fastvuln.DB.Sync.
type realMachine struct {
	db    *fastvuln.DB
	cache string
}

func newRealMachine() (*realMachine, error) {
	cache, err := os.MkdirTemp("", "syncreplay-")
	if err != nil {
		return nil, err
	}
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: cache, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return nil, err
	}
	return &realMachine{db: db, cache: cache}, nil
}

func (m *realMachine) sync(ctx context.Context, st *stream.Store) (*fastvuln.SyncResult, error) {
	return m.db.Sync(ctx, fastvuln.SyncOptions{Store: st, MinInterval: -1})
}

func (m *realMachine) close() { _ = os.RemoveAll(m.cache) }

// runSingle applies the delta of cmd/syncbytes (n packages per shard) to the
// bundle and reports the first sync and the sync after it, by accounting and
// by the real Sync.
func runSingle(ctx context.Context, base []byte, n int) error {
	c, err := newChain(base)
	if err != nil {
		return err
	}
	up, err := c.publish(ctx)
	if err != nil {
		return err
	}
	rm, err := newRealMachine()
	if err != nil {
		return err
	}
	defer rm.close()
	m := &machine{name: "single"}
	fmt.Println("| Sync | Files downloaded | Files reused | Downloaded | Pointer | Requests | Publisher upload | Real Sync downloaded | Real Sync requests |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
	row := func(name string, up int64, cold bool) error {
		s := c.snapshot(nil)
		c0 := c.mem.counts()
		res, err := rm.sync(ctx, c.st)
		if err != nil {
			return err
		}
		_, rq := c.mem.since(c0)
		b, q, f, u := m.sync(s, cold)
		fmt.Printf("| %s | %d | %d | %s | %s | %d | %s | %s | %d |\n", name, f, u, size(b-s.pointerBytes), size(s.pointerBytes), q, size(up), size(res.Bytes), rq)
		if res.Bytes != b-s.pointerBytes || res.Files != f || rq != q {
			return fmt.Errorf("%s: accounting %d B, %d files, %d requests; the real Sync %d B, %d files, %d requests", name, b-s.pointerBytes, f, q, res.Bytes, res.Files, rq)
		}
		return nil
	}
	if err := row("cold", up, true); err != nil {
		return err
	}
	for _, sh := range c.m.Shards {
		ids, mod := syncbytesDelta(c.res[sh], n)
		if c.res[sh], err = fst.ApplyDeltaToResult(c.res[sh], ids, mod, fst.DefaultCompactionThreshold); err != nil {
			return err
		}
		c.m.SetCursor(sh, c.m.Cursors[sh].Add(time.Minute))
	}
	if up, err = c.publish(ctx); err != nil {
		return err
	}
	return row("after a delta", up, false)
}

// syncbytesDelta is the delta of cmd/syncbytes: one advisory per package, n
// packages spread over the sorted package names of the shard.
func syncbytesDelta(r *fst.BuildShardResult, n int) ([]string, []fst.ExtractedRange) {
	ranges, err := fst.EffectiveRanges(r)
	if err != nil {
		fatal(err)
	}
	seen := map[string]bool{}
	var pkgs []string
	for _, x := range ranges {
		if !seen[x.Pkg] {
			seen[x.Pkg] = true
			pkgs = append(pkgs, x.Pkg)
		}
	}
	sort.Strings(pkgs)
	ids := make([]string, 0, n)
	modified := make([]fst.ExtractedRange, 0, n)
	for j := 0; j < n && j < len(pkgs); j++ {
		id := fmt.Sprintf("GHSA-sync-bench-%d", j)
		ids = append(ids, id)
		modified = append(modified, fst.ExtractedRange{
			Pkg: pkgs[j*len(pkgs)/n], Fixed: "99.0.0", Kind: fst.KindFixedExclusive, Adv: id,
			Meta: &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityHigh},
		})
	}
	return ids, modified
}

// loadBundle packs a bundle directory as the tarball Publish reads.
func loadBundle(dir string) ([]byte, error) {
	m, err := fst.ReadDirManifest(dir)
	if err != nil {
		return nil, err
	}
	body, err := os.ReadFile(filepath.Join(dir, fst.ManifestPath))
	if err != nil {
		return nil, err
	}
	refs := m.Files()
	files := make([]fst.File, 0, 1+len(refs))
	files = append(files, fst.File{Path: fst.ManifestPath, Data: body})
	for _, ref := range refs {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(ref.Path)))
		if err != nil {
			return nil, err
		}
		files = append(files, fst.File{Path: ref.Path, Sha256: ref.Sha256, Data: b})
	}
	var buf bytes.Buffer
	if err := fst.JoinBundle(&buf, files); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// memStream is a stream in memory that counts what crosses it.
type memStream struct {
	pointer      []byte
	version      int
	blobs        map[string][]byte
	uploaded     int64
	blobBytes    int64
	pointerBytes int64
	requests     int64
}

type tally struct{ bytes, requests int64 }

func (m *memStream) counts() tally { return tally{m.blobBytes + m.pointerBytes, m.requests} }

func (m *memStream) since(t tally) (bytes, requests int64) {
	return m.blobBytes + m.pointerBytes - t.bytes, m.requests - t.requests
}

func (m *memStream) String() string { return "mem://syncreplay" }

func (m *memStream) GetPointer(_ context.Context, ifNoneMatch string) ([]byte, string, error) {
	if m.pointer == nil {
		return nil, "", stream.ErrNoPointer
	}
	m.requests++
	v := fmt.Sprint(m.version)
	if v == ifNoneMatch {
		return nil, "", stream.ErrNotModified
	}
	m.pointerBytes += int64(len(m.pointer))
	return m.pointer, v, nil
}

func (m *memStream) PutPointer(_ context.Context, body []byte, _ *stream.Pointer, _ string) error {
	m.pointer = body
	m.version++
	return nil
}

func (m *memStream) PutBlob(_ context.Context, sha string, b []byte) error {
	m.blobs[sha] = b
	m.uploaded += int64(len(b))
	return nil
}

func (m *memStream) HasBlob(_ context.Context, sha string) (bool, error) {
	_, ok := m.blobs[sha]
	return ok, nil
}

func (m *memStream) GetBlob(_ context.Context, sha string) (io.ReadCloser, error) {
	b, ok := m.blobs[sha]
	if !ok {
		return nil, fmt.Errorf("no blob %s", sha)
	}
	m.requests++
	return &counted{Reader: bytes.NewReader(b), n: &m.blobBytes}, nil
}

type counted struct {
	*bytes.Reader
	n *int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	*c.n += int64(n)
	return n, err
}

func (*counted) Close() error { return nil }

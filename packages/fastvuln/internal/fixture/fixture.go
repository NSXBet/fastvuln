// Package fixture builds small bundles for tests and examples across
// packages. It panics on error: its input is fixed.
package fixture

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
)

// CheckBundle is an npm-only bundle built at builtAt with:
//
//   - evil@1.0.0: malware MAL-2026-1 (critical), aliased by GHSA-evil (high,
//     every version below 2.0.0)
//   - lodash below 4.17.21: GHSA-35jh (critical, aka CVE-2021-23337) and,
//     from 4.0.0, GHSA-low (low)
func CheckBundle(builtAt time.Time) []byte {
	mal := &fst.AdvisoryMeta{Kind: fst.KindMalware, Severity: fst.SeverityCritical, Aliases: []string{"GHSA-evil"}}
	ghsaEvil := &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityHigh, Aliases: []string{"MAL-2026-1"}}
	lodash := &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityCritical, Aliases: []string{"CVE-2021-23337"}}
	lodashLow := &fst.AdvisoryMeta{Kind: fst.KindVuln, Severity: fst.SeverityLow}
	return Bundle(builtAt, []fst.ExtractedRange{
		{Pkg: "evil", Intro: "1.0.0", Fixed: "1.0.0", Kind: fst.KindPoint, Adv: "MAL-2026-1", Meta: mal},
		{Pkg: "evil", Intro: "", Fixed: "2.0.0", Kind: fst.KindFixedExclusive, Adv: "GHSA-evil", Meta: ghsaEvil},
		{Pkg: "lodash", Intro: "", Fixed: "4.17.21", Kind: fst.KindFixedExclusive, Adv: "GHSA-35jh", Meta: lodash},
		{Pkg: "lodash", Intro: "4.0.0", Fixed: "4.17.21", Kind: fst.KindFixedExclusive, Adv: "GHSA-low", Meta: lodashLow},
	})
}

// Cache installs CheckBundle as the default ("osv") database of a new
// cache root under dir, verified at verifiedAt, and returns the root.
func Cache(dir string, verifiedAt time.Time) string {
	root, err := os.MkdirTemp(dir, "fastvuln-cache-")
	if err != nil {
		panic(err)
	}
	db, err := localdb.Open(root, "osv")
	if err != nil {
		panic(err)
	}
	st := localdb.State{Origin: "fixture", VerifiedAt: verifiedAt, CheckedAt: verifiedAt}
	if err := db.Install(CheckBundle(verifiedAt.Add(-24*time.Hour)), st, "f1f1"); err != nil {
		panic(err)
	}
	return root
}

// MalwareBundle is an npm-only bundle where pkg@1.0.0 is malware MAL-<pkg>.
func MalwareBundle(pkg string, builtAt time.Time) []byte {
	return OSVBundle("MAL-"+pkg, pkg, builtAt, []string{"1.0.0"}, nil)
}

// OSVBundle makes a publishable synthetic bundle by exercising the OSV ZIP builder.
func OSVBundle(id, pkg string, builtAt time.Time, versions []string, events []fst.OSVEvent) []byte {
	versionsJSON, _ := json.Marshal(versions)
	eventsJSON, _ := json.Marshal(events)
	var dump bytes.Buffer
	z := zip.NewWriter(&dump)
	w, err := z.Create("advisory.json")
	if err != nil {
		panic(err)
	}
	_, err = fmt.Fprintf(w, `{"id":%q,"modified":%q,"affected":[{"package":{"ecosystem":"npm","name":%q},"versions":%s,"ranges":[{"type":"SEMVER","events":%s}]}]}`, id, builtAt.Format(time.RFC3339Nano), pkg, versionsJSON, eventsJSON)
	if err != nil {
		panic(err)
	}
	if err := z.Close(); err != nil {
		panic(err)
	}
	result, err := fst.BuildShardFromZip("npm", dump.Bytes())
	if err != nil {
		panic(err)
	}
	m := &fst.Manifest{Source: "osv", Shards: []string{"npm"}, BuiltAt: builtAt}
	m.SetCursor("npm", builtAt)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{result}); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// Bundle packs ranges into an npm-only bundle built (and with its cursor)
// at builtAt.
func Bundle(builtAt time.Time, ranges []fst.ExtractedRange) []byte {
	data, err := fst.BuildShardFromRanges("npm", ranges)
	if err != nil {
		panic(err)
	}
	m := &fst.Manifest{BuiltAt: builtAt, Source: "osv", Shards: []string{"npm"}}
	m.SetCursor("npm", builtAt)
	var buf bytes.Buffer
	if err := fst.PackBundleFromResults(&buf, m, []*fst.BuildShardResult{{Shard: "npm", Data: data}}); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

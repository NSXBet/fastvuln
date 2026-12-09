package main

import (
	"cmp"
	"slices"
	"strings"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fst"
)

// This file is an independent oracle: a line-by-line port of how api.osv.dev
// decides whether a version is affected (osv.dev
// go/internal/database/datastore/vulnerability_matching.go:
// versionIsMatchEcosystem, versionIsMatchEcosystemVersionsList,
// sortAffectedEvents, eventTypeOrder). It reads the records' raw events, not
// fst's extracted intervals, so it checks the extraction as well as the index.
// Version parsing is fst.ParseVersion — the same osv-scalibr comparator the API
// uses for the semantic ecosystems.

// rawAffected is one affected[] entry as the record states it.
type rawAffected struct {
	versions []string
	ranges   [][]rawEvent // non-GIT ranges only
}

type rawEvent struct{ typ, value string }

func eventsOf(evs []fst.OSVEvent) []rawEvent {
	out := make([]rawEvent, 0, len(evs))
	for _, e := range evs {
		switch {
		case e.Introduced != "":
			out = append(out, rawEvent{"introduced", e.Introduced})
		case e.LastAffected != "":
			out = append(out, rawEvent{"last_affected", e.LastAffected})
		case e.Fixed != "":
			out = append(out, rawEvent{"fixed", e.Fixed})
		case e.Limit != "":
			out = append(out, rawEvent{"limit", e.Limit})
		}
	}
	return out
}

func eventTypeOrder(t string) int {
	switch t {
	case "introduced":
		return 0
	case "last_affected":
		return 1
	case "fixed":
		return 2
	case "limit":
		return 3
	}
	return 4
}

func compareVersions(a, b fst.CanonicalVersion) int {
	switch {
	case a.Less(b):
		return -1
	case b.Less(a):
		return 1
	}
	return 0
}

// osvVersion mirrors osv.dev's parseWrapped (go/osv/ecosystem/wrapper.go): the
// literal "0" is a zero below every version, pre-releases included; anything
// else goes through the ecosystem's parser.
type osvVersion struct {
	v      fst.CanonicalVersion
	isZero bool
}

func parseOSV(shard, s string) (osvVersion, bool) {
	if s == "0" {
		return osvVersion{isZero: true}, true
	}
	v, ok := fst.ParseVersion(shard, s)
	return osvVersion{v: v}, ok
}

func compareOSV(a, b osvVersion) int {
	switch {
	case a.isZero && b.isZero:
		return 0
	case a.isZero:
		return -1
	case b.isZero:
		return 1
	}
	return compareVersions(a.v, b.v)
}

func sortAffectedEvents(shard string, events []rawEvent) {
	failed := false
	slices.SortFunc(events, func(a, b rawEvent) int {
		if failed {
			return eventTypeOrder(a.typ) - eventTypeOrder(b.typ)
		}
		pa, okA := parseOSV(shard, a.value)
		pb, okB := parseOSV(shard, b.value)
		if !okA || !okB {
			failed = true
			return eventTypeOrder(a.typ) - eventTypeOrder(b.typ)
		}
		if res := compareOSV(pa, pb); res != 0 {
			return res
		}
		return eventTypeOrder(a.typ) - eventTypeOrder(b.typ)
	})
	if failed {
		slices.SortFunc(events, func(a, b rawEvent) int {
			return cmp.Or(strings.Compare(a.value, b.value), eventTypeOrder(a.typ)-eventTypeOrder(b.typ))
		})
	}
}

// osvAffected answers whether api.osv.dev would report the queried version
// affected by any of the package's affected entries.
func osvAffected(shard string, entries []rawAffected, query string) bool {
	v, ok := parseOSV(shard, query)
	if !ok {
		return false
	}
	for _, a := range entries {
		for _, s := range a.versions {
			if p, ok := parseOSV(shard, s); ok && compareOSV(v, p) == 0 {
				return true
			}
		}
		for _, rg := range a.ranges {
			evs := append([]rawEvent(nil), rg...)
			sortAffectedEvents(shard, evs)
			if rangeMatches(shard, evs, v) {
				return true
			}
		}
	}
	return false
}

func rangeMatches(shard string, evs []rawEvent, v osvVersion) bool {
	for i := len(evs) - 1; i >= 0; i-- {
		parsed, ok := parseOSV(shard, evs[i].value)
		if !ok {
			continue
		}
		c := compareOSV(v, parsed)
		if c < 0 {
			continue
		}
		if evs[i].typ == "introduced" {
			return true
		}
		if c == 0 {
			return evs[i].typ == "last_affected"
		}
		return false
	}
	return false
}

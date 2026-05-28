// Package fst implements a deterministic vulnerability lookup engine keyed
// on `(shard, package, version)` triples, backed by an immutable vellum FST
// (base layer) and a mutable secondary map (LSM delta layer).
//
// See bench/FST-POC-PLAN.md for the design contract.
package fst

// CompositeKey returns the byte sequence the FST and secondary store for a
// given (package, version) pair. The NUL separator is never present in valid
// package names or SemVer-style versions across the OSV ecosystems the POC
// supports, and it sorts versions of the same package contiguously which
// makes future prefix-iteration queries (`AllVulnerableVersionsOf(pkg)`)
// trivial to add without a schema change.
//
// This is the single source of truth: builder, delta apply, and lookup all
// route through it so a divergent encoding can't silently make queries miss.
func CompositeKey(pkg, version string) []byte {
	b := make([]byte, 0, len(pkg)+1+len(version))
	b = append(b, pkg...)
	b = append(b, 0x00)
	b = append(b, version...)
	return b
}

package fst

import "strings"

// PkgKey returns the bytes the FST uses as a key for a given package name.
// The FST value is a packed uint64: bits 63..24 = blob offset (40 bits),
// bits 23..0 = blob length (24 bits). Both are 0 for packages with no
// ranges (never written to the FST).
func PkgKey(pkg string) []byte {
	return []byte(pkg)
}

// NormalizePkg maps a package name to the form the index is keyed by, so a
// query matches however the client spelled the name. Applied to advisory
// names at build time and to every query.
//
//   - PyPI: PEP 503 — case-insensitive, runs of "-", "_" and "." equivalent.
//     pip requests /simple/pyyaml/ for an advisory filed against "PyYAML".
//   - NuGet: package IDs are case-insensitive, and the v3 flat container
//     serves them lowercased ("newtonsoft.json" for "Newtonsoft.Json").
//   - Packagist: Composer names are case-insensitive. composer.lock says
//     "wwbn/avideo" for advisories filed against "WWBN/AVideo".
//
// Every other ecosystem is matched exactly (npm, Go module paths and Maven
// coordinates are case-sensitive).
func NormalizePkg(shard, name string) string {
	switch shard {
	case "PyPI":
		return normalizePEP503(name)
	case "NuGet", "Packagist":
		return strings.ToLower(name)
	}
	return name
}

func normalizePEP503(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	sep := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '-' || c == '_' || c == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

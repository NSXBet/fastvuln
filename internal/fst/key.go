package fst

// PkgKey returns the bytes the FST uses as a key for a given package name.
// The FST value is a packed uint64: bits 63..24 = blob offset (40 bits),
// bits 23..0 = blob length (24 bits). Both are 0 for packages with no
// ranges (never written to the FST).
func PkgKey(pkg string) []byte {
	return []byte(pkg)
}

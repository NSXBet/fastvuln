//go:build !unix

package main

import "os"

func writeTimings(f *os.File, tree []byte) {
	_, _ = f.Write(tree)
}

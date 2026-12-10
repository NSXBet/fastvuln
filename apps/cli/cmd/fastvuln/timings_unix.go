//go:build unix

package main

import (
	"os"
	"syscall"
)

func writeTimings(f *os.File, tree []byte) {
	// os.File.Write raises SIGPIPE on stderr. The raw write leaves EPIPE
	// to this best-effort path without changing signal handling elsewhere.
	_, _ = syscall.Write(int(f.Fd()), tree)
}

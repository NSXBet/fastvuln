//go:build !windows

package main

import (
	"io"
	"os"
	"syscall"
)

// execTool replaces this process with the real tool: no child process, no
// signal forwarding, the tool's exit code is the command's.
func execTool(bin, tool string, args []string, _ io.Reader, _, stderr io.Writer) int {
	err := syscall.Exec(bin, append([]string{tool}, args...), os.Environ())
	_, _ = io.WriteString(stderr, "fastvuln: exec "+bin+": "+err.Error()+"\n")
	return 127
}

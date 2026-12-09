//go:build !windows

package main

import (
	"io"
	"syscall"
)

// execTool replaces this process with the real tool: no child process, no
// signal forwarding, the tool's exit code is the command's.
func execTool(bin, tool string, args []string, _ io.Reader, _, stderr io.Writer, handoff func()) int {
	argv, env := append([]string{tool}, args...), packageManagerEnv()
	handoff()
	err := syscall.Exec(bin, argv, env)
	_, _ = io.WriteString(stderr, "fastvuln: exec "+bin+": "+err.Error()+"\n")
	return 127
}

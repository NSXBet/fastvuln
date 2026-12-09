//go:build !windows

package main

import (
	"io"
	"os"
	"os/exec"
	"syscall"
)

// forwardedSignals are passed on to a tool run as a child (runTool).
var forwardedSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// exitStatus is the exit code of a child that failed: 128+n when signal n
// ended it, as a shell reports it.
func exitStatus(exit *exec.ExitError) int {
	if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return exit.ExitCode()
}

// execTool replaces this process with the real tool: no child process, no
// signal forwarding, the tool's exit code is the command's.
func execTool(bin, tool string, args []string, _ io.Reader, _, stderr io.Writer, handoff func()) int {
	argv, env := append([]string{tool}, args...), packageManagerEnv()
	handoff()
	err := syscall.Exec(bin, argv, env)
	_, _ = io.WriteString(stderr, "fastvuln: exec "+bin+": "+err.Error()+"\n")
	return 127
}

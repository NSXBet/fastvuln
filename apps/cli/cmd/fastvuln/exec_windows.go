package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
)

// forwardedSignals are passed on to a tool run as a child (runTool). A
// console sends Ctrl-C to every process attached to it already.
var forwardedSignals = []os.Signal{os.Interrupt}

// exitStatus is the exit code of a child that failed.
func exitStatus(exit *exec.ExitError) int { return exit.ExitCode() }

// execTool runs the real tool and returns its exit code (Windows has no
// exec).
func execTool(bin, _ string, args []string, stdin io.Reader, stdout, stderr io.Writer, _ func()) int {
	cmd := exec.Command(bin, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.Env = packageManagerEnv()
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		_, _ = io.WriteString(stderr, "fastvuln: "+err.Error()+"\n")
		return 127
	}
	return 0
}

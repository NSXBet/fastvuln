package main

import (
	"errors"
	"io"
	"os/exec"
)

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

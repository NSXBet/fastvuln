//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestMetricsTimingsWithBlockedStderr(t *testing.T) {
	t.Setenv("FASTVULN_SOURCES", defaultSources)
	logs := logEnv(t)
	root := cacheRoot(t, time.Now().Add(-time.Hour))
	raw, _ := json.Marshal([]string{"check", "--cache-dir", root, "npm", "lodash", "4.17.21"})

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	fd := int(writer.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	var chunk [4096]byte
	for {
		_, err := syscall.Write(fd, chunk[:])
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// Keep the read end open but unread. The child must be free to exit
	// even if optional metrics output is waiting for space in the pipe.
	if err := syscall.SetNonblock(fd, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(os.Environ(), "FASTVULN_TEST_ARGS="+string(raw), "FASTVULN_TIMINGS=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stderr = writer
	if err := cmd.Run(); err != nil {
		t.Fatalf("check with saturated timings pipe: %v (deadline %v)", err, ctx.Err())
	}
	if got := logLines(t, logs); len(got) != 1 {
		t.Fatalf("got %d lines", len(got))
	}
}

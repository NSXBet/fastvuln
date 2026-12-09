//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package events_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"golang.org/x/sys/unix"
)

func TestLogRefusesNonRegularAndHardLinkedEntries(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	now := time.Now()
	fifo := filepath.Join(dir, events.FileName(now.AddDate(0, 0, -90)))
	dailyDir := filepath.Join(dir, events.FileName(now.AddDate(0, 0, -91)))
	hard := filepath.Join(dir, events.FileName(now.AddDate(0, 0, -92)))
	target := filepath.Join(outside, "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, hard); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dailyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(dir, events.Event{At: now.AddDate(0, 0, -92)}); err == nil {
		t.Error("appended to a hard link")
	}
	if err := events.Prune(dir, now, time.Hour, 1); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{fifo, dailyDir, hard} {
		if _, err := os.Lstat(name); err != nil {
			t.Errorf("pruned a non-log entry: %v", err)
		}
	}
	if got, err := os.ReadFile(target); string(got) != "untouched" || err != nil {
		t.Fatalf("external file changed: %q, %v", got, err)
	}
}

func TestExpiredAppendDoesNotWriteAfterLockReleases(t *testing.T) {
	dir := t.TempDir()
	ev := events.Event{At: time.Now(), Kind: events.KindCheck}
	if err := events.Append(dir, ev); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, events.FileName(ev.At)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	line, err := events.Marshal(&ev)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- events.WriteCurrentLine(ctx, dir, line) }()
	<-ctx.Done()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("append after deadline: %v", err)
	}
	if got, bad, err := events.Read(dir, time.Time{}); len(got) != 1 || bad != 0 || err != nil {
		t.Fatalf("got %d records, %d bad: %v", len(got), bad, err)
	}
}

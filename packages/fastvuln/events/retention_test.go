//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows

package events

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type cancelDuringPrune struct {
	context.Context
	checks int
}

func (c *cancelDuringPrune) Err() error {
	c.checks++
	if c.checks >= 3 {
		return context.Canceled
	}
	return nil
}

func TestCanceledPruneCanRetrySameDay(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	name := filepath.Join(dir, FileName(now.AddDate(0, 0, -90)))
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	prune := func(ctx context.Context) error {
		t.Helper()
		d, err := openLogDirectory(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		return d.pruneDaily(ctx, now)
	}
	if err := prune(&cancelDuringPrune{Context: context.Background()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("first prune returned %v", err)
	}
	if err := prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Fatalf("canceled prune blocked a retry: %v", err)
	}
}

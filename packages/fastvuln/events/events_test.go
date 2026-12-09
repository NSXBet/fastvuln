package events_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

func TestAppendReadRotate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for i := range 3 {
		if err := events.Append(dir, events.Event{Kind: events.KindSync, At: t0.Add(time.Duration(i) * time.Hour), Trigger: "timer", Outcome: "unchanged"}); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, events.File))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("log mode %v %v, want 0600", fi.Mode().Perm(), err)
		}
	}
	// A torn or foreign line is skipped and counted, not fatal.
	f, _ := os.OpenFile(filepath.Join(dir, events.File), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("{\"v\":1,\"kind\n")
	_ = f.Close()

	evs, bad, err := events.Read(dir, t0.Add(time.Hour))
	if err != nil || bad != 1 || len(evs) != 2 || evs[0].V != events.Version {
		t.Fatalf("read: %d events, %d bad, %v", len(evs), bad, err)
	}

	// Past MaxSize the log moves aside; Read still sees both files.
	big := strings.Repeat("x", events.MaxSize)
	if err := events.Append(dir, events.Event{Kind: events.KindCheck, At: t0.Add(3 * time.Hour), Error: big}); err != nil {
		t.Fatal(err)
	}
	if err := events.Rotate(dir); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(dir, events.Event{Kind: events.KindCheck, At: t0.Add(4 * time.Hour), Trigger: "cli"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, events.File+".1")); err != nil {
		t.Fatalf("no rotated file: %v", err)
	}
	evs, _, err = events.Read(dir, time.Time{})
	if err != nil || len(evs) != 5 || evs[4].Trigger != "cli" {
		t.Fatalf("after rotate: %d events, %v", len(evs), err)
	}
}

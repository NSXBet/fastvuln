package events_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
)

func TestLogRejectsRedirects(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks requires Windows privileges")
	}
	ev := events.Event{Kind: events.KindCheck, At: time.Now().AddDate(0, 0, -90)}
	name := events.FileName(ev.At)
	target := t.TempDir()
	if err := events.Append(target, ev); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(target, name)
	original, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(link, ev); err == nil {
		t.Error("appended through a linked log directory")
	}
	if got, _, _ := events.Read(link, time.Time{}); len(got) != 0 {
		t.Error("read through a linked log directory")
	}
	if err := events.Prune(link, time.Now(), time.Hour, 1); err == nil {
		t.Error("accepted a linked log directory for pruning")
	}
	if err := os.WriteFile(outside, original, 0o600); err != nil {
		t.Fatal(err)
	}

	daily := filepath.Join(dir, name)
	if err := os.Symlink(outside, daily); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(dir, ev); err == nil {
		t.Error("appended through a linked daily file")
	}
	if got, _, _ := events.Read(dir, time.Time{}); len(got) != 0 {
		t.Error("read through a linked daily file")
	}
	if err := events.Prune(dir, time.Now(), time.Hour, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(daily); err != nil {
		t.Errorf("pruned a symlink: %v", err)
	}
	if got, err := os.ReadFile(outside); err != nil || !bytes.Equal(got, original) {
		t.Errorf("changed the external file: %v, %q", err, got)
	}
}

func TestLogRejectsUnsafeModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := t.TempDir()
	ev := events.Event{At: time.Now()}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(dir, ev); err == nil {
		t.Error("accepted a group-writable log directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(dir, ev); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, events.FileName(ev.At)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(dir, ev); err == nil {
		t.Error("appended to a non-private file")
	}
	if got, _, _ := events.Read(dir, time.Time{}); len(got) != 0 {
		t.Error("read a non-private file")
	}
}

func TestLogResumesAfterTornAndOversizedLines(t *testing.T) {
	dir := t.TempDir()
	ev := events.Event{At: time.Now(), Trigger: "cli"}
	line, err := events.Marshal(&ev)
	if err != nil {
		t.Fatal(err)
	}
	old := append(bytes.TrimSuffix(line, []byte("\n")), []byte(strings.Repeat(" ", 4*events.MaxLineBytes)+"\n")...)
	old = append(old, line[:len(line)-5]...)
	if err := os.WriteFile(filepath.Join(dir, events.FileName(ev.At)), old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := events.Append(dir, ev); err != nil {
		t.Fatal(err)
	}
	got, bad, err := events.Last(dir, 1, nil)
	if err != nil || bad != 2 || len(got) != 1 || got[0].Trigger != "cli" {
		t.Fatalf("got %v, %d bad, %v", got, bad, err)
	}
}

func TestRetentionRejectsOverflow(t *testing.T) {
	t.Setenv("FASTVULN_LOG_DAYS", "9223372036854775807")
	if got := events.Retention(); got != events.DefaultRetention {
		t.Fatalf("retention overflow: %v", got)
	}
}

func TestMarshalRejectsInvalidTimestamp(t *testing.T) {
	for _, at := range []time.Time{
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("bad", 24*3600)),
	} {
		ev := events.Event{At: at}
		if _, err := json.Marshal(&ev); err == nil {
			t.Fatal("test timestamp is valid")
		}
		if got, err := events.Marshal(&ev); err == nil {
			t.Errorf("accepted invalid timestamp: %s", got)
		}
	}
}

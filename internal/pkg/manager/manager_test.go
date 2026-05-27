package manager_test

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

type fakeSource struct {
	mu      sync.Mutex
	shards  []string
	entries map[string][]string
	errOnce error
	count   int32
}

func (f *fakeSource) Name() string                                    { return "fake" }
func (f *fakeSource) Shards(_ context.Context) ([]string, error)      { return f.shards, nil }
func (f *fakeSource) Fetch(_ context.Context, shards []string, emit func(source.Entry) error) error {
	atomic.AddInt32(&f.count, 1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errOnce != nil {
		err := f.errOnce
		f.errOnce = nil
		return err
	}
	for _, sh := range shards {
		for _, k := range f.entries[sh] {
			if err := emit(source.Entry{Shard: sh, Key: k}); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestManager_InitialRefresh(t *testing.T) {
	src := &fakeSource{
		shards:  []string{"npm"},
		entries: map[string][]string{"npm": {"a", "b"}},
	}
	m, err := manager.New(context.Background(), manager.Config{
		Sources: []source.Source{src},
		Build:   build.Config{FalsePositiveRate: 0.001},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	got, err := m.Filter().MayContain("npm", "a")
	if err != nil || !got {
		t.Fatalf("expected hit, got=%v err=%v", got, err)
	}
}

func TestManager_RefreshKeepsOldOnError(t *testing.T) {
	src := &fakeSource{
		shards:  []string{"npm"},
		entries: map[string][]string{"npm": {"x"}},
	}
	m, err := manager.New(context.Background(), manager.Config{
		Sources: []source.Source{src},
		Build:   build.Config{FalsePositiveRate: 0.001},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	old := m.Filter()
	src.mu.Lock()
	src.errOnce = errSentinel
	src.mu.Unlock()

	if err := m.Refresh(context.Background()); err == nil {
		t.Fatalf("expected refresh error")
	}
	if m.Filter() != old {
		t.Fatalf("expected previous Filter to remain live after failed refresh")
	}
}

var errSentinel = sentinelErr("boom")

type sentinelErr string

func (e sentinelErr) Error() string { return string(e) }

func TestManager_WarmStartFromSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.bin")

	src := &fakeSource{
		shards:  []string{"npm"},
		entries: map[string][]string{"npm": {"warm"}},
	}
	m, err := manager.New(context.Background(), manager.Config{
		Sources:      []source.Source{src},
		Build:        build.Config{FalsePositiveRate: 0.001},
		SnapshotPath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	// A second manager with a failing source should still load from the snapshot.
	dead := &fakeSource{
		shards:  []string{"npm"},
		entries: map[string][]string{"npm": {"warm"}},
		errOnce: errSentinel,
	}
	m2, err := manager.New(context.Background(), manager.Config{
		Sources:      []source.Source{dead},
		Build:        build.Config{FalsePositiveRate: 0.001},
		SnapshotPath: path,
	})
	if err != nil {
		t.Fatalf("warm start should not require sources: %v", err)
	}
	t.Cleanup(func() { _ = m2.Close() })

	got, err := m2.Filter().MayContain("npm", "warm")
	if err != nil || !got {
		t.Fatalf("warm key missing: got=%v err=%v", got, err)
	}
}

func TestManager_BackgroundRefresh(t *testing.T) {
	src := &fakeSource{
		shards:  []string{"npm"},
		entries: map[string][]string{"npm": {"a"}},
	}
	m, err := manager.New(context.Background(), manager.Config{
		Sources:         []source.Source{src},
		Build:           build.Config{FalsePositiveRate: 0.001},
		RefreshInterval: 30 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&src.count) >= 3 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("background refresh did not trigger; count=%d", atomic.LoadInt32(&src.count))
}

func TestManager_ConcurrentReadsDuringRefresh(t *testing.T) {
	src := &fakeSource{
		shards:  []string{"npm"},
		entries: map[string][]string{"npm": {"a", "b", "c"}},
	}
	m, err := manager.New(context.Background(), manager.Config{
		Sources: []source.Source{src},
		Build:   build.Config{FalsePositiveRate: 0.001},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				f := m.Filter()
				_, _ = f.MayContain("npm", "a")
			}
		}()
	}
	for i := 0; i < 5; i++ {
		if err := m.Refresh(context.Background()); err != nil {
			t.Errorf("refresh: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}

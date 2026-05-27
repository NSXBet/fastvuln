package reloader_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/NSXBet/fastvuln/internal/pkg/reloader"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

type stubSource struct {
	shards  []string
	entries map[string][]string
}

func (s *stubSource) Name() string                               { return "stub" }
func (s *stubSource) Shards(_ context.Context) ([]string, error) { return s.shards, nil }
func (s *stubSource) Fetch(_ context.Context, shards []string, emit func(source.Entry) error) error {
	for _, sh := range shards {
		for _, k := range s.entries[sh] {
			if err := emit(source.Entry{Shard: sh, Key: k}); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReloader_HotReload(t *testing.T) {
	dir := t.TempDir()
	fixDir := filepath.Join(dir, "fixtures")
	if err := os.MkdirAll(filepath.Join(fixDir, "npm"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(fixDir, "npm", "a.json"),
		`{"affected":[{"package":{"ecosystem":"npm","name":"a"}}]}`)
	if err := os.MkdirAll(filepath.Join(fixDir, "PyPI"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(fixDir, "PyPI", "p.json"),
		`{"affected":[{"package":{"ecosystem":"PyPI","name":"p"}}]}`)

	cfgPath := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgPath, "shards: [npm]\nsources:\n  - kind: static\n    path: "+fixDir+"\n")

	// Initial manager bootstrapped from a placeholder source so that New succeeds;
	// real config comes from the first Reload.
	stub := &stubSource{shards: []string{"npm"}, entries: map[string][]string{"npm": {"placeholder"}}}
	mgr, err := manager.New(context.Background(), manager.Config{
		Sources: []source.Source{stub},
		Build:   build.Config{FalsePositiveRate: 0.001},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	rl := reloader.New(mgr, cfgPath, nil)
	if err := rl.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mgr.Filter().HasShard("PyPI") {
		t.Fatalf("expected only npm shard, got %v", mgr.Filter().Shards())
	}

	if err := rl.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rl.Close() })

	// Mutate config: include PyPI.
	writeFile(t, cfgPath, "shards: [npm, PyPI]\nsources:\n  - kind: static\n    path: "+fixDir+"\n")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Filter().HasShard("PyPI") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !mgr.Filter().HasShard("PyPI") {
		t.Fatalf("PyPI shard never appeared; successes=%d failures=%d", rl.Successes(), rl.Failures())
	}
}

func TestReloader_BadConfigKeepsOldConfig(t *testing.T) {
	dir := t.TempDir()
	fixDir := filepath.Join(dir, "fixtures")
	if err := os.MkdirAll(filepath.Join(fixDir, "npm"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(fixDir, "npm", "a.json"),
		`{"affected":[{"package":{"ecosystem":"npm","name":"a"}}]}`)
	cfgPath := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgPath, "shards: [npm]\nsources:\n  - kind: static\n    path: "+fixDir+"\n")

	stub := &stubSource{shards: []string{"npm"}, entries: map[string][]string{"npm": {"placeholder"}}}
	mgr, err := manager.New(context.Background(), manager.Config{
		Sources: []source.Source{stub},
		Build:   build.Config{FalsePositiveRate: 0.001},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	rl := reloader.New(mgr, cfgPath, nil)
	if err := rl.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	rev := mgr.Revision()

	writeFile(t, cfgPath, "not: valid: yaml: structure: ::::")
	if err := rl.Reload(context.Background()); err == nil {
		t.Fatalf("expected parse error")
	}
	if mgr.Revision() != rev {
		t.Fatalf("revision changed despite failed reload: was %d now %d", rev, mgr.Revision())
	}
	if rl.Failures() == 0 {
		t.Fatalf("expected failures counter to increment")
	}
}

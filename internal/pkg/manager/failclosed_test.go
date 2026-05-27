package manager_test

import (
	"context"
	"testing"

	"github.com/NSXBet/fastvuln/internal/pkg/build"
	"github.com/NSXBet/fastvuln/internal/pkg/manager"
	"github.com/NSXBet/fastvuln/internal/pkg/source"
)

type alwaysErr struct{ shards []string }

func (a *alwaysErr) Name() string                                                                  { return "always-err" }
func (a *alwaysErr) Shards(_ context.Context) ([]string, error)                                    { return a.shards, nil }
func (a *alwaysErr) Fetch(_ context.Context, _ []string, _ func(source.Entry) error) error {
	return errBoom
}

var errBoom = sentinelErr("boom")

func TestManager_FailClosedSentinel(t *testing.T) {
	src := &alwaysErr{shards: []string{"npm"}}
	m, err := manager.New(context.Background(), manager.Config{
		Sources: []source.Source{src},
		Build:   build.Config{Shards: []string{"npm"}, FalsePositiveRate: 0.001},
	})
	if err != nil {
		t.Fatalf("expected fail-closed sentinel, not error: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	got, err := m.Filter().MayContain("npm", "anything")
	if err != nil || !got {
		t.Fatalf("fail-closed should return true: got=%v err=%v", got, err)
	}
}

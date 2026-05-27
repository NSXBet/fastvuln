package config_test

import (
	"strings"
	"testing"

	"github.com/NSXBet/fastvuln/internal/pkg/config"
)

func TestParse_OK(t *testing.T) {
	yaml := `
shards: [npm, PyPI]
false_positive_rate: 0.001
per_shard_fpr:
  npm: 0.005
refresh_interval: 6h
snapshot_path: /var/cache/fastvuln/snap.bin
sources:
  - kind: osv-http
    url: https://example.com
    shards: [npm, PyPI]
  - kind: static
    path: ./testdata/osv-fixtures
`
	f, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Shards) != 2 || f.PerShardFPR["npm"] != 0.005 {
		t.Fatalf("unexpected parse: %+v", f)
	}
	mc, err := f.ToManagerConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(mc.Sources) != 2 {
		t.Fatalf("expected 2 sources, got %d", len(mc.Sources))
	}
	if mc.RefreshInterval == 0 {
		t.Fatalf("refresh_interval not parsed")
	}
}

func TestParse_RejectsUnknownKind(t *testing.T) {
	_, err := config.Parse([]byte("sources:\n  - kind: nope\n"))
	if err == nil || !strings.Contains(err.Error(), "unknown kind") {
		t.Fatalf("expected unknown kind error, got %v", err)
	}
}

func TestParse_RejectsUncoveredShard(t *testing.T) {
	yaml := `
shards: [Go]
sources:
  - kind: osv-http
    shards: [npm]
`
	_, err := config.Parse([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "not covered") {
		t.Fatalf("expected coverage error, got %v", err)
	}
}

func TestParse_RejectsBadDuration(t *testing.T) {
	_, err := config.Parse([]byte("refresh_interval: not-a-duration\nsources:\n  - kind: osv-http\n"))
	if err == nil {
		t.Fatal("expected error")
	}
}

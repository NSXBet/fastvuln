package fixture

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the CLI fixture bundle")

// cliBundleBuiltAt is the build time of the bundle the CLI tests install.
// The CLI is its own module (apps/cli) and cannot import this internal
// package, so it reads CheckBundle from a file kept in step by this test.
var cliBundleBuiltAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const cliBundle = "../../../../apps/cli/cmd/fastvuln/testdata/check.bundle"

// TestCLIBundle fails when the CLI fixture is not CheckBundle; refresh it
// with: go test ./internal/fixture -run CLIBundle -update
func TestCLIBundle(t *testing.T) {
	want := CheckBundle(cliBundleBuiltAt)
	if !bytes.Equal(want, CheckBundle(cliBundleBuiltAt)) {
		t.Fatal("CheckBundle is not deterministic")
	}
	if *update {
		if err := os.MkdirAll(filepath.Dir(cliBundle), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cliBundle, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(cliBundle)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is not CheckBundle (run with -update)", cliBundle)
	}
}

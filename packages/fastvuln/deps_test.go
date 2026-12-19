package fastvuln_test

import (
	"os/exec"
	"strings"
	"testing"
)

// TestFacadeDeps keeps heavy dependencies in the leaf packages that need
// them (ADR-0014): embedding fastvuln must not pull the AWS SDK, the lockfile
// extractors or anything else this list does not expect.
func TestFacadeDeps(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	allowed := []string{
		"github.com/BurntSushi/toml", // exception policy (ADR-0020)
		"github.com/NSXBet/fastvuln/packages/fastvuln",
		"github.com/NSXBet/fbr-collections/pkg/", // package-name index (MARISA trie)
		"github.com/blevesearch/mmap-go",
		"github.com/bits-and-blooms/bitset",
		"github.com/google/osv-scalibr/semantic",
		"github.com/klauspost/compress", // zstd: the files of a stream are stored compressed (ADR-0016)
		"golang.org/x/mod/internal/lazyregexp",
		"golang.org/x/mod/module", // validate Go module paths in local feeds
		"golang.org/x/mod/semver",
		"golang.org/x/sys/", // mmap
		"vendor/",           // the standard library's own vendored packages
	}
	for _, pkg := range []string{".", "./vulndb", "./localdb", "./stream", "./stream/oci"} {
		out, err := exec.Command("go", "list", "-deps", pkg).Output()
		if err != nil {
			t.Fatalf("go list %s: %v", pkg, err)
		}
		for _, dep := range strings.Fields(string(out)) {
			if !strings.Contains(strings.SplitN(dep, "/", 2)[0], ".") && !strings.HasPrefix(dep, "vendor/") {
				continue // standard library
			}
			ok := false
			for _, a := range allowed {
				if strings.HasPrefix(dep, a) {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("%s depends on %s", pkg, dep)
			}
		}
	}
}

// TestVellumOnlyInBench keeps the old FST index (ADR-0004) out of everything
// but the benchmarks that compare against it: the package-name index is a
// MARISA trie (ADR-0023).
func TestVellumOnlyInBench(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Deps " "}}`, "./...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if strings.Contains(f[0], "/bench/") {
			continue
		}
		for _, dep := range f[1:] {
			if strings.HasPrefix(dep, "github.com/blevesearch/vellum") {
				t.Errorf("%s depends on %s", f[0], dep)
			}
		}
	}
}

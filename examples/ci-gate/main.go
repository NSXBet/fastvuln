// Command ci-gate scans a npm package.json against fastvuln's npm shard.
//
// Demonstrates partial-dataset usage: a CI tool that only ships npm data and
// has no business asking about other ecosystems.
//
//	go run ./examples/ci-gate package.json
//
// Exit codes: 0 = no maybe-vuln packages, 1 = at least one needs deeper scan, 2 = error.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/NSXBet/fastvuln"
)

type pkgJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ci-gate <package.json>")
		os.Exit(2)
	}
	body, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var p pkgJSON
	if err := json.Unmarshal(body, &p); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	src := &fastvuln.StaticSource{Root: "testdata/osv-fixtures"}
	f, err := fastvuln.Build(context.Background(), fastvuln.BuildConfig{
		Shards:            []string{"npm"}, // partial dataset: only npm
		FalsePositiveRate: 0.001,
	}, src)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	suspect := 0
	for name := range p.Dependencies {
		hit, _ := f.MayContain("npm", name)
		if hit {
			fmt.Printf("[maybe-vuln] %s\n", name)
			suspect++
		}
	}
	for name := range p.DevDependencies {
		hit, _ := f.MayContain("npm", name)
		if hit {
			fmt.Printf("[maybe-vuln] %s (dev)\n", name)
			suspect++
		}
	}
	if suspect > 0 {
		fmt.Printf("%d suspect packages; run a real scanner.\n", suspect)
		os.Exit(1)
	}
	fmt.Println("clean — no slow-path scan needed.")
}

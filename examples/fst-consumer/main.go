package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/NSXBet/fastvuln/internal/fst"
)

func main() {
	ctx := context.Background()

	var engine *fst.Engine
	var err error

	if bundlePath := os.Getenv("BUNDLE_PATH"); bundlePath != "" {
		engine, err = fst.Open(ctx, fst.Config{
			Shards:          []string{"npm"},
			RefreshInterval: time.Hour,
		}, &fst.FileBundleSource{Path: bundlePath})
	} else {
		engine, err = fst.OpenFromGitHubArtifact(ctx, fst.Config{
			Repo:         "NSXBet/fastvuln",
			ArtifactName: "fastvuln-bundle",
			Token:        os.Getenv("GITHUB_TOKEN"),
			Shards:       []string{"npm"},
		})
	}
	if err != nil {
		log.Fatalf("open: %v", err)
	}
	defer engine.Close()

	cases := []struct{ pkg, version string }{
		{"lodash", "4.17.20"},
		{"lodash", "4.17.21"},
		{"definitely-not-a-real-pkg-xyz123", "1.0.0"},
	}
	// Check, not IsKnownVulnerable: a gate must treat VerdictUnknown (no
	// snapshot, unparseable version, …) as a failure, not as clean.
	for _, c := range cases {
		verdict := engine.Check("npm", c.pkg, c.version)
		fmt.Printf("%-44s @ %-12s %v\n", c.pkg, c.version, verdict)
	}
	if info, ok := engine.Snapshot(); ok {
		fmt.Printf("snapshot: npm cursor %s, loaded %s\n", info.Cursors["npm"].Format(time.RFC3339), info.LoadedAt.Format(time.RFC3339))
	}
}

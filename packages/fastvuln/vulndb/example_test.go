package vulndb_test

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream"
	"github.com/NSXBet/fastvuln/packages/fastvuln/stream/oci"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// A long-running service: load the bundle once, refresh it in the
// background, answer from memory.
func ExampleOpen() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "vulndb-example-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "bundle.tar")
	if err := os.WriteFile(path, fixture.CheckBundle(time.Now()), 0o644); err != nil {
		log.Fatal(err)
	}

	engine, err := vulndb.Open(ctx, vulndb.Config{
		Ecosystems:      []string{"npm"},
		RefreshInterval: 10 * time.Minute,
	}, &vulndb.FileSource{Path: path})
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	for _, v := range []string{"4.17.20", "4.17.21", "not-a-version"} {
		fmt.Println("lodash", v, engine.Check("npm", "lodash", v))
	}
	// Output:
	// lodash 4.17.20 vulnerable
	// lodash 4.17.21 not_vulnerable
	// lodash not-a-version unknown
}

// The same, fed by the public bundle stream: each refresh is one
// conditional request, and the bundle downloads only when it changed.
// Snapshot().VerifiedAt bounds how stale an answer can be.
func ExampleOpen_stream() {
	ctx := context.Background()
	be, err := oci.Parse("ghcr.io/nsxbet/fastvuln-bundle:current")
	if err != nil {
		log.Fatal(err)
	}
	engine, err := vulndb.Open(ctx, vulndb.Config{Ecosystems: []string{"npm", "PyPI"}},
		&stream.Source{Store: oci.New(be)})
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	if info, ok := engine.Snapshot(); ok && time.Since(info.VerifiedAt) > 48*time.Hour {
		log.Printf("vulnerability data is stale (verified %s)", info.VerifiedAt)
	}
	fmt.Println(engine.Check("npm", "lodash", "4.17.20"))
}

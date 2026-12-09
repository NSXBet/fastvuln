package lockfile_test

import (
	"context"
	"fmt"
	"log"

	"github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

// Turn a source tree's lockfiles into queries for fastvuln.DB.Check.
func ExampleExtract() {
	found, err := lockfile.Extract(context.Background(), "testdata/tree")
	if err != nil {
		log.Fatal(err)
	}
	for _, q := range found.Queries() {
		fmt.Println(q.Ecosystem, q.Name, q.Version, found.Where(q))
	}
	for _, s := range found.Skipped {
		fmt.Println("skipped", s)
	}
	// Output:
	// PyPI Django 4.2.0 [py/requirements.txt]
	// npm evil 1.0.0 [web/package-lock.json]
	// npm left-pad 1.3.0 [web/package-lock.json]
	// npm lodash 4.17.20 [tool/bun.lock web/package-lock.json]
	// skipped py/requirements.txt: flask>=2.0 (not pinned)
}

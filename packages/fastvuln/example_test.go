package fastvuln_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource/datasourcetest"
	"github.com/NSXBet/fastvuln/packages/fastvuln/internal/fixture"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// exampleCache stands in for a cache directory a Sync has filled: lodash
// below 4.17.21 is vulnerable and evil@1.0.0 is malware.
func exampleCache() string { return fixture.Cache(exampleRoot, time.Now()) }

// Check a batch of package versions and act on the report.
func Example() {
	ctx := context.Background()
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: exampleCache()})
	if err != nil {
		log.Fatal(err)
	}
	// In a real tool, sync first. Use DefaultMinInterval to poll at most once
	// per hour.
	report, err := db.Check(ctx, []fastvuln.Query{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
		{Ecosystem: "npm", Name: "evil", Version: "1.0.0"},
	}, fastvuln.CheckOptions{})
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range report.Results {
		fmt.Printf("%s@%s: %s\n", r.Name, r.Version, r.Verdict)
		for _, f := range r.Findings {
			fmt.Printf("  %s %s %v\n", f.Kind, f.Severity, f.IDs)
		}
	}
	fmt.Println("database:", report.Database.Status, "exit code:", report.ExitCode())
	// Output:
	// lodash@4.17.20: vulnerable
	//   vuln critical [GHSA-35jh]
	//   vuln low [GHSA-low]
	// lodash@4.17.21: not_vulnerable
	// evil@1.0.0: vulnerable
	//   malware critical [MAL-2026-1 GHSA-evil]
	// database: fresh exit code: 1
}

// Keep the local database current from the public stream. Run it before
// every check. Set MinInterval to throttle network polls.
func ExampleDB_Sync() {
	ctx := context.Background()
	db, err := fastvuln.Open(fastvuln.Options{})
	if err != nil {
		log.Fatal(err)
	}
	res, err := db.Sync(ctx, fastvuln.SyncOptions{MinInterval: fastvuln.DefaultMinInterval})
	if err != nil {
		// The previous database, if any, is still installed.
		log.Fatal(err)
	}
	fmt.Println(res.Outcome, res.State.VerifiedAt)
}

// Query the engine directly when the report format is not needed, such as
// a hot loop in a long-running process.
func ExampleDB_Engine() {
	db, err := fastvuln.Open(fastvuln.Options{CacheDir: exampleCache()})
	if err != nil {
		log.Fatal(err)
	}
	engine, err := db.Engine("npm")
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	fmt.Println(engine.Check("npm", "lodash", "4.17.21"))
	verdict, matches := engine.Lookup("npm", "evil", "1.0.0")
	fmt.Println(verdict)
	for _, m := range matches {
		fmt.Println(" ", m.ID, m.Kind, m.Severity, m.Kind == vulndb.KindMalware)
	}
	// Output:
	// not_vulnerable
	// vulnerable
	//   GHSA-evil vuln high false
	//   MAL-2026-1 malware critical true
}

var exampleRoot string

func TestMain(m *testing.M) {
	var blocked atomic.Bool
	http.DefaultTransport = datasourcetest.LoopbackTransport(func(err error) {
		blocked.Store(true)
		fmt.Fprintln(os.Stderr, err)
	})
	dir, err := os.MkdirTemp("", "fastvuln-examples-")
	if err != nil {
		log.Fatal(err)
	}
	exampleRoot = dir
	// A sync prunes the metrics log: the tests', not the user's.
	_ = os.Setenv("FASTVULN_LOG_DIR", filepath.Join(dir, "logs"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	if blocked.Load() {
		code = 1
	}
	os.Exit(code)
}

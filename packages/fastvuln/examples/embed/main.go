// Command embed is a third-party CLI with fastvuln built in: it checks the
// lockfiles of a directory, offline, with no fastvuln binary installed.
//
//	go run ./examples/embed [dir]
//
// The first run downloads the database from the public stream (or builds it
// from the OSV dumps with FASTVULN_FROM_OSV=1); later runs within an hour do
// not touch the network.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
	"github.com/NSXBet/fastvuln/packages/fastvuln/lockfile"
)

func main() {
	ctx := context.Background()
	dir := "."
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}

	db, err := fastvuln.Open(fastvuln.Options{})
	if err != nil {
		log.Fatal(err)
	}
	if os.Getenv("FASTVULN_FROM_OSV") != "" {
		_, err = db.SyncFromOSV(ctx, fastvuln.OSVOptions{})
	} else {
		_, err = db.Sync(ctx, fastvuln.SyncOptions{})
	}
	if err != nil {
		log.Printf("sync failed, using the local database as is: %v", err)
	}

	found, err := lockfile.Extract(ctx, dir)
	if err != nil {
		log.Fatal(err)
	}
	report, err := db.Check(ctx, found.Queries(), fastvuln.CheckOptions{})
	if err != nil {
		log.Fatal(err)
	}
	report.Skipped = found.Skipped // an unreadable lockfile makes ExitCode 2
	for _, r := range report.Results {
		for _, f := range r.Findings {
			fmt.Printf("%s %s@%s: %s %s %v in %v\n", r.Ecosystem, r.Name, r.Version, f.Kind, f.Severity, f.IDs, found.Where(fastvuln.Query{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}))
		}
	}
	fmt.Printf("%d packages, %d vulnerable (%d malware), database %s\n",
		report.Summary.Queries, report.Summary.Vulnerable, report.Summary.Malware, report.Database.Status)
	os.Exit(report.ExitCode())
}

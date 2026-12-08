// Package fastvuln checks package versions against known vulnerabilities and
// malware, offline, from a local copy of the OSV database.
//
// It is the SDK behind the fastvuln CLI, for tools that want the same
// answers built in:
//
//	db, err := fastvuln.Open(fastvuln.Options{})
//	if err != nil { … }
//	if _, err := db.Sync(ctx, fastvuln.SyncOptions{}); err != nil { … }
//	report, err := db.Check(ctx, []fastvuln.Query{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"}}, fastvuln.CheckOptions{})
//	os.Exit(report.ExitCode())
//
// Sync keeps the local database current from a bundle stream (the public
// GHCR stream by default) and costs nothing when it ran less than an hour
// ago. Check answers in the report format of docs/schema/check-output.v1.json:
// one result per query, advisories that alias each other grouped, malware
// never hidden behind a vulnerability, and the database's freshness.
//
// The packages underneath are usable on their own:
//
//   - vulndb: the engine; Check and Lookup on one bundle, memory-mapped or
//     refreshed in the background for a long-running service
//   - localdb: the on-disk database Sync maintains
//   - stream, stream/oci, stream/s3: bundle streams (publish and fetch)
//   - lockfile: lockfiles of a source tree as queries
//
// Importing this package does not pull in the AWS SDK or the lockfile
// extractors: they live in stream/s3 and lockfile.
//
// Design records: docs/adr (0012 the report contract, 0013 the local
// database, 0014 this layout).
package fastvuln

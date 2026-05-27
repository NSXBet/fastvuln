// Package fastvuln is a fast negative lookup for package vulnerabilities.
//
// It answers "is this package definitely free of known vulnerabilities?" in
// nanoseconds, using a sharded probabilistic filter built from the public
// OSV.dev data dump.
//
// See README.md and IDEA.md for the design.
package fastvuln

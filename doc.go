// Package fastvuln is a fast negative lookup for package vulnerabilities.
//
// It answers "is this package definitely free of known vulnerabilities?" in
// nanoseconds, using a sharded probabilistic filter built from the public
// OSV.dev data dump.
//
// The public API is intentionally thin: Source, Entry, BuildConfig, Build,
// and (later) Manager/Config. The heavy lifting lives in:
//
//   - filter/            — generic sharded filter engine
//   - internal/pkg/build — Source → Filter pipeline
//   - internal/pkg/osv   — minimal OSV record parser
//   - internal/pkg/static — directory-backed Source for fixtures
//
// See README.md, IDEA.md, and PLAN.md.
package fastvuln

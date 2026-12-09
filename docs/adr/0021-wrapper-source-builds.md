# ADR-0021: Restrict source builds in checked Python installs

**Status:** Proposed

## Context

A dry run can build a Python source distribution to learn what it
depends on. That build can run package code before fastvuln has checked
the resolved versions. A lockfile is useful only if the subsequent
install keeps the same build restriction.

## Decision

Both the explicit wrappers and the shims ask pip for wheels only
(`--only-binary=:all:`) and ask uv not to build (`--no-build`). Use these
restrictions for resolution and the real install. Refuse explicit URLs,
Git references and local package paths in arguments and requirements
files. Refuse pip configuration that supplies implicit requirements
or options the wrapper cannot inspect. Read uv's structured install
plan and refuse unreadable plans rather than assuming nothing changes.
For `uv sync`, check only the packages selected from the lockfile and
keep the real sync on that lockfile.

Do not retry resolution with source builds enabled. Exit with code
`2` and explain why the wrapper did not build the package.
`FASTVULN_ALLOW_SOURCE_BUILD=1` restores normal source handling for a
trusted install, with a warning before resolution. It works the same
through a shim and an explicit wrapper without reserving a package
manager flag. The registry-version check still runs.

## Consequences

Source-only projects and packages need an explicit opt-in. The wrappers
are not a sandbox. pip's wheel-only flag filters index candidates. When
dependency metadata contains a direct reference to a source package,
pip can still run that package's build code before fastvuln has a verdict,
even without the opt-in. Use trusted indexes and scan the lockfile
separately in CI.

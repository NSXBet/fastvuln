SHELL := /usr/bin/env bash

GO        ?= go
GOLANGCI  ?= golangci-lint
# The Go SDK and engine; the CLI is apps/cli. go.work ties them together.
SDK       := packages/fastvuln
TURBO     := bunx turbo

# Run everything CI runs: Go and TypeScript tests, lint and typecheck, through
# turbo (Go via its experimental go.work support).
.PHONY: ci
ci: install
	$(TURBO) run lint test typecheck build

.PHONY: bootstrap
bootstrap:
	cd $(SDK) && $(GO) mod download
	cd apps/cli && $(GO) mod download

.PHONY: install
install:
	bun install --frozen-lockfile

.PHONY: lint
lint: install
	$(TURBO) run lint

.PHONY: fmt
fmt:
	gofmt -w packages apps
	cd $(SDK) && $(GO) mod tidy
	cd apps/cli && $(GO) mod tidy

.PHONY: test
test: install
	$(TURBO) run test

.PHONY: test-ts
test-ts: install
	$(TURBO) run test typecheck --filter=fastvuln-client --filter=@nsxbet/fastvuln-bun-scanner --filter=docs-web

# Real package managers (Bun, pnpm, Poetry, npm, pip, uv) against a local
# registry, index and database; see e2e/README.md.
.PHONY: e2e
e2e: install
	bunx tsc --noEmit -p e2e
	bun e2e/run.ts

.PHONY: test-property
test-property:
	cd $(SDK) && $(GO) test -tags=property -run=Property -count=20 ./...

.PHONY: bench
bench:
	cd $(SDK) && $(GO) test -bench=. -benchmem -run=^$$ -count=10 ./... | tee bench/latest.txt

.PHONY: bench-compare
bench-compare:
	@test -f $(SDK)/bench/main.txt || (echo "bench/main.txt missing; run 'make bench' on main first" && exit 1)
	$(GO) install golang.org/x/perf/cmd/benchstat@latest
	cd $(SDK) && benchstat bench/main.txt bench/latest.txt

# Empirically prove the FST engine works against the real OSV corpus: exact
# recall over enumerated affected versions, safe-version exclusion, a
# differential oracle dominated by out-of-range queries, no false positives,
# and determinism. Exits non-zero on any violation, so it gates CI. Override
# the ecosystem with VALIDATE_ECO=PyPI (etc).
.PHONY: validate
validate: ## Validate the FST engine against real OSV; writes bench/validation-<eco>.md
	cd $(SDK) && $(GO) run ./bench/cmd/validate \
		-ecosystem $(or $(VALIDATE_ECO),npm) \
		-markdown bench/validation-$(or $(VALIDATE_ECO),npm).md

# Compare full-catalog in-memory representations (the FST engine, the same range
# set held naively in a Go slice/map, and the raw OSV dump) against the OSV npm
# shard — all 100% coverage, the evidence behind ADR-0001's choice of the FST.
# Downloads the OSV dump on first run; cache controlled via BENCH_CACHE.
.PHONY: ram-compare
ram-compare:
	cd $(SDK) && $(GO) run ./bench/cmd/ramcompare \
		-mode all \
		-ecosystem $(or $(RAMCOMPARE_ECO),npm) \
		-out bench/ramcompare-$(or $(RAMCOMPARE_ECO),npm).json \
		-markdown bench/RAMCOMPARE.md
	@echo
	@echo "Wrote bench/RAMCOMPARE.md and bench/ramcompare-$(or $(RAMCOMPARE_ECO),npm).json"

# Run the range-aware FST over every OSV ecosystem, then aggregate (every shard
# in one process — realistic prod RAM). First run downloads ~1-2 GB of zips.
.PHONY: ram-compare-all
ram-compare-all:
	cd $(SDK) && $(GO) run ./bench/cmd/ramcompare \
		-mode fst -ecosystem all \
		-out bench/ramcompare-all.json \
		-markdown bench/RAMCOMPARE-ALL.md
	@echo
	@echo "Wrote bench/RAMCOMPARE-ALL.md and bench/ramcompare-all.json"

# Multi-shard subset: npm + Go + PyPI. Override via RAMCOMPARE_SUBSET="npm,Go,PyPI,Maven".
.PHONY: ram-compare-subset
ram-compare-subset:
	cd $(SDK) && $(GO) run ./bench/cmd/ramcompare \
		-mode fst -ecosystem $(or $(RAMCOMPARE_SUBSET),npm,Go,PyPI) \
		-out bench/ramcompare-subset.json \
		-markdown bench/RAMCOMPARE-SUBSET.md
	@echo
	@echo "Wrote bench/RAMCOMPARE-SUBSET.md and bench/ramcompare-subset.json"

.PHONY: clean
clean:
	rm -rf tmp $(SDK)/bench/latest.txt

# ---------- LSM secondary bench ----------
.PHONY: lsm-bench
lsm-bench: ## Bench secondary LSM structure candidates; writes bench/LSM-SECONDARY.md
	cd $(SDK) && $(GO) run ./bench/cmd/lsmsecondary \
		-mode all \
		-out bench/lsm-secondary.json \
		-markdown bench/LSM-SECONDARY.md
	@echo
	@echo "Wrote bench/LSM-SECONDARY.md and bench/lsm-secondary.json"

# ---------- SDK example ----------
.PHONY: run-embed
run-embed: ## Run the embedding example on this repo (FASTVULN_FROM_OSV=1 builds the database from OSV)
	cd $(SDK) && go run ./examples/embed ../..

# ---------- README bench-table embed ----------
.PHONY: readme-bench-table
readme-bench-table: ram-compare ## Regenerate RAMCOMPARE.md and embed table into README.md
	bash scripts/embed-bench-table.sh

# ---------- act targets (local GHA runs) ----------
.PHONY: act-check
act-check:
	@command -v act >/dev/null 2>&1 || { echo "act not installed — run: brew install act"; exit 1; }

.PHONY: act-install
act-install:
	brew install act

.PHONY: act-build
act-build: act-check ## Run the build-full workflow locally via act
	act workflow_dispatch \
		-W .github/workflows/build.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-delta
act-delta: act-check ## Run the build-delta workflow locally via act
	act workflow_dispatch \
		-W .github/workflows/delta.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-validate
act-validate: act-check ## Run the validate-engine workflow locally via act
	act workflow_dispatch \
		-W .github/workflows/validate.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-ram-compare
act-ram-compare: act-check ## Run the ram-compare workflow locally via act
	act workflow_dispatch \
		-W .github/workflows/ram-compare.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

# ---------- Release dry run ----------
.PHONY: release-snapshot
release-snapshot: ## Build every release archive into dist/ without publishing (GoReleaser)
	mise x goreleaser@2.20.0 -- goreleaser release --snapshot --clean --skip=publish

# ---------- Comparison with osv-scanner ----------
.PHONY: compare
compare: ## fastvuln scan vs osv-scanner --offline on $(SDK)/bench/compare/corpus (downloads both databases)
	bun $(SDK)/bench/compare/run.ts

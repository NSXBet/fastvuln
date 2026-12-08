SHELL := /usr/bin/env bash

GO        ?= go
GOLANGCI  ?= golangci-lint
PKGS      ?= ./...

# Run everything CI runs.
.PHONY: ci
ci: lint test test-ts

.PHONY: bootstrap
bootstrap:
	$(GO) mod download
	$(GO) mod tidy

.PHONY: lint
lint:
	$(GOLANGCI) run
	$(GO) vet $(PKGS)

.PHONY: fmt
fmt:
	$(GO) fmt $(PKGS)
	$(GO) mod tidy

.PHONY: test
test:
	$(GO) test -race -count=1 $(PKGS)

# The TypeScript workspace (fastvuln-client, the Bun scanner). Bun comes
# from integrations/mise.toml, so these run from that directory.
.PHONY: test-ts
test-ts:
	cd integrations && mise exec -- bun install --frozen-lockfile
	cd integrations && mise exec -- bun test
	cd integrations && mise exec -- bun run typecheck

.PHONY: test-property
test-property:
	$(GO) test -tags=property -run=Property -count=20 $(PKGS)

.PHONY: bench
bench:
	mkdir -p bench
	$(GO) test -bench=. -benchmem -run=^$$ -count=10 $(PKGS) | tee bench/latest.txt

.PHONY: bench-compare
bench-compare:
	@test -f bench/main.txt || (echo "bench/main.txt missing; run 'make bench' on main first" && exit 1)
	$(GO) install golang.org/x/perf/cmd/benchstat@latest
	benchstat bench/main.txt bench/latest.txt

# Empirically prove the FST engine works against the real OSV corpus: exact
# recall over enumerated affected versions, safe-version exclusion, a
# differential oracle dominated by out-of-range queries, no false positives,
# and determinism. Exits non-zero on any violation, so it gates CI. Override
# the ecosystem with VALIDATE_ECO=PyPI (etc).
.PHONY: validate
validate: ## Validate the FST engine against real OSV; writes bench/validation-<eco>.md
	mkdir -p bench
	$(GO) run ./bench/cmd/validate \
		-ecosystem $(or $(VALIDATE_ECO),npm) \
		-markdown bench/validation-$(or $(VALIDATE_ECO),npm).md

# Compare full-catalog in-memory representations (the FST engine, the same range
# set held naively in a Go slice/map, and the raw OSV dump) against the OSV npm
# shard — all 100% coverage, the evidence behind ADR-0001's choice of the FST.
# Downloads the OSV dump on first run; cache controlled via BENCH_CACHE.
.PHONY: ram-compare
ram-compare:
	mkdir -p bench
	$(GO) run ./bench/cmd/ramcompare \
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
	mkdir -p bench
	$(GO) run ./bench/cmd/ramcompare \
		-mode fst -ecosystem all \
		-out bench/ramcompare-all.json \
		-markdown bench/RAMCOMPARE-ALL.md
	@echo
	@echo "Wrote bench/RAMCOMPARE-ALL.md and bench/ramcompare-all.json"

# Multi-shard subset: npm + Go + PyPI. Override via RAMCOMPARE_SUBSET="npm,Go,PyPI,Maven".
.PHONY: ram-compare-subset
ram-compare-subset:
	mkdir -p bench
	$(GO) run ./bench/cmd/ramcompare \
		-mode fst -ecosystem $(or $(RAMCOMPARE_SUBSET),npm,Go,PyPI) \
		-out bench/ramcompare-subset.json \
		-markdown bench/RAMCOMPARE-SUBSET.md
	@echo
	@echo "Wrote bench/RAMCOMPARE-SUBSET.md and bench/ramcompare-subset.json"

.PHONY: clean
clean:
	rm -rf tmp bench/latest.txt

# ---------- LSM secondary bench ----------
.PHONY: lsm-bench
lsm-bench: ## Bench secondary LSM structure candidates; writes bench/LSM-SECONDARY.md
	mkdir -p bench
	$(GO) run ./bench/cmd/lsmsecondary \
		-mode all \
		-out bench/lsm-secondary.json \
		-markdown bench/LSM-SECONDARY.md
	@echo
	@echo "Wrote bench/LSM-SECONDARY.md and bench/lsm-secondary.json"

# ---------- SDK example ----------
.PHONY: run-embed
run-embed: ## Run the embedding example on this repo (FASTVULN_FROM_OSV=1 builds the database from OSV)
	go run ./examples/embed .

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
compare: ## fastvuln scan vs osv-scanner --offline on bench/compare/corpus (downloads both databases)
	cd integrations && mise exec -- bun ../bench/compare/run.ts

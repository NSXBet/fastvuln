SHELL := /usr/bin/env bash

GO        ?= go
GOLANGCI  ?= golangci-lint
PKGS      ?= ./...

# Run everything CI runs.
.PHONY: ci
ci: lint test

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

.PHONY: ram-proof
ram-proof:
	mkdir -p bench
	$(GO) run ./bench/cmd/ramproof > bench/ram-report.json
	@cat bench/ram-report.json

# Empirically prove BOTH engines work against the real OSV corpus: bloom has
# zero false negatives + on-target FPR; FST recalls every enumerated affected
# version and never false-positives. Exits non-zero on any violation, so it can
# gate CI. Override the ecosystem with VALIDATE_ECO=PyPI (etc).
.PHONY: validate
validate: ## Validate both engines against real OSV; writes bench/validation-<eco>.md
	mkdir -p bench
	$(GO) run ./bench/cmd/validate \
		-ecosystem $(or $(VALIDATE_ECO),npm) \
		-markdown bench/validation-$(or $(VALIDATE_ECO),npm).md

# Compare deterministic in-memory layouts (FST, front-coded, blob+offsets,
# map, slice, bloom, rawjson) against the OSV npm shard. Downloads the OSV
# dump on first run; cache controlled via BENCH_CACHE (default $TMPDIR/...).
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

# Run FST + bloom + fst_ranges over every OSV ecosystem, then aggregate (every
# shard in one process — realistic prod RAM). First run downloads ~1-2 GB of
# zips. The `fst_ranges` mode is the range-aware index (100% advisory coverage,
# including range-only) that the 5-agent research converged on.
.PHONY: ram-compare-all
ram-compare-all:
	mkdir -p bench
	$(GO) run ./bench/cmd/ramcompare \
		-mode fst -ecosystem all \
		-out bench/ramcompare-all.json \
		-markdown bench/RAMCOMPARE-ALL.md
	@echo
	@echo "Wrote bench/RAMCOMPARE-ALL.md and bench/ramcompare-all.json"

# Multi-shard subset: npm + Go + PyPI. Useful when the user's workload only
# touches those three ecosystems and the all-shard footprint is overkill.
# Override the list via RAMCOMPARE_SUBSET="npm,Go,PyPI,Maven".
.PHONY: ram-compare-subset
ram-compare-subset:
	mkdir -p bench
	$(GO) run ./bench/cmd/ramcompare \
		-mode fst -ecosystem $(or $(RAMCOMPARE_SUBSET),npm,Go,PyPI) \
		-out bench/ramcompare-subset.json \
		-markdown bench/RAMCOMPARE-SUBSET.md
	@echo
	@echo "Wrote bench/RAMCOMPARE-SUBSET.md and bench/ramcompare-subset.json"

.PHONY: e2e
e2e:
	$(GO) test -tags=e2e -count=1 -timeout=60s ./e2e/...

.PHONY: e2e-real
e2e-real:
	FASTVULN_ALLOW_REAL_OSV=1 $(GO) test -tags=realosv -count=1 -timeout=10m -v ./e2e/...

.PHONY: smoke
smoke:
	scripts/smoke.sh

.PHONY: run
run:
	@echo "Starting osv-proxy on :8088 with real OSV data (npm,Hex,crates.io)"
	@echo "Swagger UI: http://localhost:8088/docs"
	@echo "Stats:      http://localhost:8088/stats"
	$(GO) run ./examples/osv-proxy --addr :8088 --shards npm,Hex,crates.io

.PHONY: run-static
run-static:
	@echo "Starting osv-proxy on :8088 with offline static fixtures (npm,PyPI,Go)"
	@echo "Swagger UI: http://localhost:8088/docs"
	$(GO) run ./examples/osv-proxy --addr :8088 --shards npm,PyPI,Go --static

.PHONY: snapshot
snapshot:
	mkdir -p tmp
	$(GO) run ./cmd/fastvuln build --source-dir=testdata/osv-fixtures --out=tmp/snapshot.bin

.PHONY: inspect
inspect:
	$(GO) run ./cmd/fastvuln inspect tmp/snapshot.bin

.PHONY: clean
clean:
	rm -rf tmp bench/latest.txt bench/ram-report.json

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

# ---------- FST consumer example ----------
.PHONY: run-fst-consumer
run-fst-consumer: ## Run the FST consumer example (needs GITHUB_TOKEN or BUNDLE_PATH)
	GITHUB_TOKEN=$$(gh auth token 2>/dev/null || echo "") go run ./examples/fst-consumer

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

.PHONY: act-build-fst
act-build-fst: act-check ## Run WF1 (build-full) locally via act
	act workflow_dispatch \
		-W .github/workflows/build-fst.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-delta-fst
act-delta-fst: act-check ## Run WF2 (apply-delta) locally via act
	act workflow_dispatch \
		-W .github/workflows/delta-fst.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-build-bloom
act-build-bloom: act-check ## Run the bloom build-full workflow locally via act
	act workflow_dispatch \
		-W .github/workflows/build-bloom.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-delta-bloom
act-delta-bloom: act-check ## Run the bloom apply-delta workflow locally via act
	act workflow_dispatch \
		-W .github/workflows/delta-bloom.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

.PHONY: act-ram-compare
act-ram-compare: act-check ## Run the ram-compare workflow locally via act
	act workflow_dispatch \
		-W .github/workflows/ram-compare.yml \
		-P ubuntu-latest=catthehacker/ubuntu:act-latest

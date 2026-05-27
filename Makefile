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

.PHONY: e2e
e2e:
	docker compose -f e2e/compose.yml up --abort-on-container-exit --exit-code-from runner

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

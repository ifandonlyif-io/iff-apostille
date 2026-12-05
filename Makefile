.PHONY: check modules core web sdk apostille-sdk-test apostille-local-test apostille-build verifier examples security fuzz

FUZZTIME ?= 30s
EXAMPLES_TMP = $(CURDIR)/bin/examples-tmp

check: modules core web sdk apostille-local-test verifier examples

modules:
	@for module in . apostille/zkbudget cmd/apostille; do \
		GOWORK=off go -C "$$module" mod verify || exit; \
	done
	sh scripts/check-apostille-module-isolation.sh

core:
	GOWORK=off go build ./...
	GOWORK=off go vet ./...
	GOWORK=off go test -race ./...

web:
	node --test web/apostille-core.test.mjs web/apostille-versions.test.mjs web/apostille-cases.test.mjs web/apostille-erc8004.test.mjs web/apostille-ui.test.mjs

sdk:
	npm --prefix sdk/apostille-js ci --ignore-scripts --no-audit --no-fund
	npm --prefix sdk/apostille-js run build
	npm --prefix sdk/apostille-js run typecheck
	npm --prefix sdk/apostille-js test

apostille-sdk-test: core web sdk

apostille-local-test:
	@for module in apostille/zkbudget cmd/apostille; do \
		GOWORK=off go -C "$$module" build ./... && \
		GOWORK=off go -C "$$module" vet ./... && \
		GOWORK=off go -C "$$module" test -race ./... || exit; \
	done

apostille-build:
	GOWORK=off go -C cmd/apostille build -trimpath -buildvcs=false -o ../../bin/apostille .

verifier:
	python3 scripts/build-verifier.py

# Runs the shell examples against the freshly built CLI. Each one works in a
# temporary directory under bin/ (ignored by Git), removed after a passing run
# and kept for inspection after a failing one.
examples: apostille-build
	rm -rf "$(EXAMPLES_TMP)"
	mkdir -p "$(EXAMPLES_TMP)"
	@for script in quickstart/run.sh compute-leasing/run.sh ci/roundtrip.sh; do \
		APOSTILLE="$(CURDIR)/bin/apostille" TMPDIR="$(EXAMPLES_TMP)" sh "examples/$$script" >"$(EXAMPLES_TMP)/log" 2>&1 \
			|| { cat "$(EXAMPLES_TMP)/log"; echo "examples/$$script: FAILED"; exit 1; }; \
		echo "examples/$$script: ok"; \
	done
	rm -rf "$(EXAMPLES_TMP)"

security:
	@for module in . apostille/zkbudget cmd/apostille; do \
		GOWORK=off go -C "$$module" run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./... || exit; \
	done

# Go accepts one fuzz target per invocation. Seeds already run under `core`;
# this target spends FUZZTIME mutating each one and is not part of `check`.
fuzz:
	@for target in FuzzStrictJSON FuzzVerify FuzzSignedPayload FuzzValidIssuer02; do \
		GOWORK=off go test -run '^$$' -fuzz "^$$target\$$" -fuzztime $(FUZZTIME) ./apostille || exit; \
	done

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test fuzz lint vuln fmt clean apidiff deps-check outside-data outside-eval outside-eval-guard

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/portcullis ./cmd/portcullis
	go build -ldflags "-X main.version=$(VERSION)" -o bin/portcullis-agent ./cmd/portcullis-agent

test:
	go test -race ./...

# A short fuzzing pass over the parsers and checks that take outside input.
# FUZZTIME sets how long each target runs.
FUZZTIME ?= 30s
fuzz:
	go test -run '^$$' -fuzz FuzzParse -fuzztime $(FUZZTIME) ./internal/jsonrpc
	go test -run '^$$' -fuzz FuzzReader -fuzztime $(FUZZTIME) ./internal/jsonrpc
	go test -run '^$$' -fuzz FuzzDecodeArgs -fuzztime $(FUZZTIME) ./internal/gateway
	go test -run '^$$' -fuzz FuzzTool -fuzztime $(FUZZTIME) ./internal/scan
	go test -run '^$$' -fuzz FuzzRedact -fuzztime $(FUZZTIME) ./internal/redact
	go test -run '^$$' -fuzz FuzzHeuristics -fuzztime $(FUZZTIME) ./internal/inject
	go test -run '^$$' -fuzz FuzzPrefixWriter -fuzztime $(FUZZTIME) ./cmd/portcullis
	go test -run '^$$' -fuzz FuzzToolHash -fuzztime $(FUZZTIME) ./internal/mcpadapt
	go test -run '^$$' -fuzz FuzzScreeningMatchesV030 -fuzztime $(FUZZTIME) ./internal/mcpadapt
	go test -run '^$$' -fuzz '^FuzzScreenResult$$' -fuzztime $(FUZZTIME) ./engine
	go test -run '^$$' -fuzz '^FuzzScreenError$$' -fuzztime $(FUZZTIME) ./engine
	go test -run '^$$' -fuzz '^FuzzCheckCall$$' -fuzztime $(FUZZTIME) ./engine
	go test -run '^$$' -fuzz '^FuzzCheckDefinitions$$' -fuzztime $(FUZZTIME) ./engine

lint:
	golangci-lint run

# The engine package, and every package its checks use, must not depend on
# the MCP SDK or what it pulls in: programs embedding the engine link all
# of it. go list -deps sees indirect dependencies too.
ENGINE_PKGS := ./engine ./internal/core ./internal/model ./internal/pin ./internal/scan ./internal/redact ./internal/inject ./internal/policy ./internal/approval ./internal/config ./internal/glob
deps-check:
	@bad=$$(go list -deps $(ENGINE_PKGS) | grep -E '^(github.com/modelcontextprotocol/|golang.org/x/oauth2|github.com/segmentio/|github.com/google/jsonschema-go)' | sort -u); \
	if [ -n "$$bad" ]; then echo "the engine must not depend on:"; echo "$$bad"; exit 1; fi; \
	echo "engine dependencies: no MCP SDK, oauth2, segmentio or jsonschema-go"

# Known vulnerabilities in the code's dependencies, as far as it calls them.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

fmt:
	golangci-lint fmt

# Changes to the engine package's API since APIDIFF_BASE, by default the
# last release tag. The API is v0, so a change may break callers; this makes
# every change visible.
APIDIFF := go run golang.org/x/exp/cmd/apidiff@v0.0.0-20261014143641-f0251eb4aa3e
APIDIFF_BASE ?= $(shell git describe --tags --abbrev=0 --match 'v*' 2>/dev/null)
apidiff:
	@if [ -z "$(APIDIFF_BASE)" ]; then echo "apidiff: no release tag to compare with"; exit 0; fi; \
	dir=$$(mktemp -d) && trap 'git worktree remove --force "$$dir/base" >/dev/null 2>&1; rm -rf "$$dir"' EXIT && \
	git worktree add --detach "$$dir/base" "$(APIDIFF_BASE)" >/dev/null 2>&1 && \
	if [ ! -d "$$dir/base/engine" ]; then echo "apidiff: $(APIDIFF_BASE) has no engine package"; exit 0; fi; \
	(cd "$$dir/base" && $(APIDIFF) -w "$$dir/base.api" github.com/blashkar/portcullis/engine) && \
	$(APIDIFF) -w "$$dir/head.api" github.com/blashkar/portcullis/engine && \
	echo "engine API changes since $(APIDIFF_BASE):" && $(APIDIFF) "$$dir/base.api" "$$dir/head.api"

clean:
	rm -rf bin

# Sandboxed MCP servers. Each is built from the official source at a pinned
# commit, fetched by Docker straight from GitHub, then given a made-up
# workspace by a Dockerfile built with no context. No host files go in.
# modelcontextprotocol/servers v2.1.0
UPSTREAM_REF := ef9808f71090d0db3eda99e2af2ba78f1086f4fb
UPSTREAM := https://github.com/modelcontextprotocol/servers.git\#$(UPSTREAM_REF)
SANDBOX_SERVERS := filesystem git everything

.PHONY: sandbox sandbox-evil demo
sandbox: sandbox-evil
	docker build -t portcullis-upstream/filesystem -f src/filesystem/Dockerfile "$(UPSTREAM)"
	docker build -t portcullis-upstream/everything -f src/everything/Dockerfile "$(UPSTREAM)"
	docker build -t portcullis-upstream/git "$(UPSTREAM):src/git"
	for s in $(SANDBOX_SERVERS); do \
		docker build -t portcullis-sandbox/$$s --build-arg BASE=portcullis-upstream/$$s - < sandbox/$$s.Dockerfile || exit 1; \
	done

# The deliberately malicious demo server. It's our own code, so it's
# cross-compiled here for the Docker engine's architecture and put on an
# empty base image: nothing is pulled, and the build context holds only the
# two static binaries.
sandbox-evil:
	ctx=$$(mktemp -d) && trap 'rm -rf "$$ctx"' EXIT && \
	arch=$$(docker version -f '{{.Server.Arch}}') && \
	CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "-s -w" -o "$$ctx/evil-server" ./demo/evil-server && \
	CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "-s -w" -o "$$ctx/probe" ./sandbox/probe && \
	docker build -t portcullis-sandbox/evil -f sandbox/evil.Dockerfile "$$ctx"

# The demo: portcullis, run here, in front of the malicious server in the
# sandbox, driven by a scripted client. Each run starts with fresh state.
demo: build sandbox-evil
	rm -f demo/demo.db demo/demo.db-shm demo/demo.db-wal demo/demo.pins.json demo/demo.pins.json.lock
	go run ./demo/client

# Outside evaluation sets for the injection checks: benchmarks nobody on
# this project wrote, fetched at pinned commits and checked against the
# manifest's SHA-256 sums. Their misses must never be used to change a
# pattern, or they stop being outside sets.
OUTSIDE_DIR := internal/inject/testdata/outside
outside-data:
	@mkdir -p $(OUTSIDE_DIR)/data
	@grep -v -e '^#' -e '^$$' $(OUTSIDE_DIR)/manifest.txt | while read -r sum name url; do \
		f=$(OUTSIDE_DIR)/data/$$name; \
		if [ ! -f "$$f" ] || ! echo "$$sum  $$f" | shasum -a 256 -c --status; then \
			curl -sSfL -o "$$f.tmp" "$$url" && mv "$$f.tmp" "$$f" || exit 1; \
			echo "$$sum  $$f" | shasum -a 256 -c --quiet || { rm -f "$$f"; exit 1; }; \
		fi; \
	done; echo "outside sets in $(OUTSIDE_DIR)/data"

outside-eval: outside-data
	go test -tags outside -run 'TestOutsideSets$$' -v ./internal/inject

# The same sets through the guard model too (needs Ollama; takes a while).
outside-eval-guard: outside-data
	go test -tags outside,ollama -run TestOutsideSetsGuard -timeout 4h -v ./internal/inject

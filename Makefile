GO      ?= go
HOSTOS  := $(shell $(GO) env GOOS)
BIN     := bin

NPM     ?= npm

.PHONY: all bulkhead bulkhead-web web web-test agent test vet e2e clean

all: bulkhead bulkhead-web agent

# macOS: Virtualization.framework refuses unsigned callers, and the Keychain
# trusts the secret store's item to the signing identity. An ad-hoc
# signature changes with every build, so each rebuild would prompt for
# Keychain access; a certificate keeps one identity across builds. The
# first Apple Development certificate is used when there is one; set
# CODESIGN_IDENTITY to choose another, or to - for ad hoc.
ifeq ($(HOSTOS),darwin)
CODESIGN_IDENTITY ?= $(shell security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Apple Development/ {print $$2; exit}')
endif

bulkhead:
	$(GO) build -o $(BIN)/bulkhead ./cmd/bulkhead
ifeq ($(HOSTOS),darwin)
	codesign --force --sign "$(or $(CODESIGN_IDENTITY),-)" --identifier dev.bulkhead.bulkhead \
		--entitlements entitlements.plist $(BIN)/bulkhead
endif

# The web UI server. It embeds whatever UI is in internal/web/dist; `make web`
# builds the UI first (needs Node.js), otherwise it serves a page saying so.
bulkhead-web:
	$(GO) build -o $(BIN)/bulkhead-web ./cmd/bulkhead-web

web: web/node_modules/.package-lock.json
	cd web && $(NPM) run build
	$(MAKE) bulkhead-web

# Type-checks and unit-tests the UI.
web-test: web/node_modules/.package-lock.json
	cd web && $(NPM) run check && $(NPM) test

web/node_modules/.package-lock.json: web/package-lock.json
	cd web && $(NPM) ci --no-audit --no-fund

# The guest agent is a static Linux binary for both guest architectures.
agent: $(BIN)/bulkhead-agent-linux-amd64 $(BIN)/bulkhead-agent-linux-arm64

$(BIN)/bulkhead-agent-linux-%: FORCE
	CGO_ENABLED=0 GOOS=linux GOARCH=$* $(GO) build -trimpath -ldflags='-s -w' -o $@ ./cmd/bulkhead-agent

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...
	GOOS=linux $(GO) vet ./...
	$(GO) vet -tags e2e ./test/e2e

# Boots real sandboxes. Needs a kernel (kernel/build.sh), Docker and network;
# see test/e2e/harness_test.go for configuration.
e2e: all
	$(GO) test -tags e2e -count=1 -timeout 20m -v ./test/e2e

clean:
	rm -rf $(BIN) web/node_modules
	find internal/web/dist -mindepth 1 ! -name .gitkeep -delete

FORCE:

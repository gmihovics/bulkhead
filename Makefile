GO      ?= go
HOSTOS  := $(shell $(GO) env GOOS)
BIN     := bin

.PHONY: all bulkhead agent test vet e2e clean

all: bulkhead agent

bulkhead:
	$(GO) build -o $(BIN)/bulkhead ./cmd/bulkhead
ifeq ($(HOSTOS),darwin)
	# Virtualization.framework refuses unsigned callers.
	codesign --force --sign - --entitlements entitlements.plist $(BIN)/bulkhead
endif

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
	rm -rf $(BIN)

FORCE:

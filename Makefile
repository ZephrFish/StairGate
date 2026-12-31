GO      ?= go
EMBED   := internal/workers/images/bin
ARCHES  := arm64 amd64
LDFLAGS := -s -w

.PHONY: build linux lab acceptance regression bench test integration lint clean

build: linux lab
	mkdir -p dist
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/stairgate ./cmd/stairgate

# The worker and gateway binaries are embedded in the host CLI.
linux:
	set -e; for arch in $(ARCHES); do \
	  mkdir -p $(EMBED)/linux-$$arch; \
	  for cmd in stairgate-worker stairgate-gateway; do \
	    CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(EMBED)/linux-$$arch/$$cmd ./cmd/$$cmd; \
	  done; \
	done

# The synthetic outside world used by the acceptance suite, also embedded.
lab:
	set -e; for arch in $(ARCHES); do \
	  mkdir -p tests/lab/bin/linux-$$arch; \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o tests/lab/bin/linux-$$arch/stairgate-lab ./cmd/stairgate-lab; \
	done

# These use the dedicated stairgate engine and write reports to evidence-out.
acceptance: linux lab
	$(GO) test -tags integration -count 1 -timeout 90m -v ./tests/acceptance

regression: linux lab
	$(GO) test -tags integration -count 1 -timeout 90m -v ./tests/regression

bench: linux lab
	$(GO) test -tags integration -count 1 -timeout 60m -v ./tests/benchmarks

test:
	$(GO) test -race ./...

# Needs a disposable Docker engine: STAIRGATE_TEST_HOST=unix:///path/docker.sock
integration: linux
	$(GO) test -race -tags integration -timeout 20m ./internal/workers/...

lint:
	@out=$$(gofmt -l $$(git ls-files -co --exclude-standard '*.go')); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	$(GO) vet ./...
	GOOS=linux $(GO) vet ./...

clean:
	rm -rf dist $(addprefix $(EMBED)/linux-,$(ARCHES))

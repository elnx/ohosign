VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := ohosign

PERMS_URLS := https://raw.gitcode.com/openharmony/security_access_token/raw/master/services/accesstokenmanager/permission_definitions.json \
	https://gitcode.com/api/v5/repos/openharmony/security_access_token/raw/services/accesstokenmanager/permission_definitions.json \
	https://api.gitcode.com/api/v5/repos/openharmony/security_access_token/raw/services/accesstokenmanager/permission_definitions.json
PERMS_FILE := resources/permission_definitions.json

.PHONY: all build run test vet fmt update-perms sign-tool dist linux darwin windows hooks clean help FORCE

all: build

build: update-perms
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BIN) .

run:
	go run . $(ARGS)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

update-perms:
	@echo "Checking permission definitions..."
	@tmp=$$(mktemp); \
	fetched=0; \
	for url in $(PERMS_URLS); do \
		if curl -fsSL --connect-timeout 10 --max-time 60 "$$url" -o $$tmp 2>/dev/null \
			&& jq -e '.definePermissions | type == "array" and length > 0' $$tmp >/dev/null 2>&1; then \
			fetched=1; \
			break; \
		fi; \
		echo "  WARNING: invalid or failed response from $$url"; \
	done; \
	if [ $$fetched -eq 0 ]; then \
		echo "  WARNING: fetch failed or blocked, using existing."; \
	elif cmp -s $$tmp "$(PERMS_FILE)"; then \
		echo "  Up to date."; \
	else \
		mv $$tmp "$(PERMS_FILE)"; \
		echo "  Updated $(PERMS_FILE)."; \
	fi; \
	rm -f $$tmp

sign-tool:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/hap-sign-tool ./cmd/hap-sign-tool

# Cross-compile matrix: add "<os>/<arch>" or binary entries to extend dist.
DIST_BINS := $(BIN)
DIST_PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

platform_os = $(word 1,$(subst /, ,$(1)))
platform_arch = $(word 2,$(subst /, ,$(1)))
arch_label = $(if $(filter amd64,$(1)),x64,$(1))
platform_label = $(call platform_os,$(1))-$(call arch_label,$(call platform_arch,$(1)))
platform_ext = $(if $(filter windows,$(call platform_os,$(1))),.exe,)
bin_pkg = $(if $(filter $(BIN),$(1)),.,./cmd/$(1))
platform_targets = $(foreach b,$(DIST_BINS),dist/$(b)-$(call platform_label,$(1))$(call platform_ext,$(1)))
os_targets = $(foreach p,$(filter $(1)/%,$(DIST_PLATFORMS)),$(call platform_targets,$(p)))

DIST_TARGETS := $(foreach p,$(DIST_PLATFORMS),$(call platform_targets,$(p)))

# update-perms must finish before any artifact compiles (it changes an embed).
dist: update-perms
	@$(MAKE) --no-print-directory $(DIST_TARGETS)
linux: $(call os_targets,linux)
darwin: $(call os_targets,darwin)
windows: $(call os_targets,windows)

# Target name format: dist/<bin>-<os>-<arch>[.exe].
# Each artifact is an independent target, so `make -j dist` builds every
# OS/arch/binary combination in parallel.
target_bin = $(word 1,$(subst -, ,$(1)))
target_os = $(word 2,$(subst -, ,$(1)))
target_arch = $(patsubst x64,amd64,$(basename $(word 3,$(subst -, ,$(1)))))
dist/%: FORCE
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=$(call target_os,$*) GOARCH=$(call target_arch,$*) go build -trimpath -ldflags "$(LDFLAGS)" -o $@ $(call bin_pkg,$(call target_bin,$*))

FORCE:

hooks:
	git config core.hooksPath .githooks
	@echo "Git hooks enabled: commits run go fix on staged Go changes."

clean:
	rm -rf bin dist

help:
	@echo "Available targets:"
	@echo "  build        - Update perms + build ohosign into bin/"
	@echo "  dist         - Update perms + cross-build all platforms into dist/"
	@echo "  linux        - Build linux/amd64 and linux/arm64"
	@echo "  darwin       - Build darwin/amd64 and darwin/arm64"
	@echo "  windows      - Build windows/amd64 and windows/arm64"
	@echo "  sign-tool    - Build the hap-sign-tool CLI into bin/"
	@echo "  update-perms - Fetch latest permission_definitions.json"
	@echo "  clean        - Remove bin/ and dist/"
	@echo "  hooks        - Enable git hooks (go fix before commit)"
	@echo "  run ARGS=... - Run with arguments"
	@echo "  fmt          - Format Go code with gofmt"
	@echo "  test         - Run tests"
	@echo "  vet          - Run go vet"

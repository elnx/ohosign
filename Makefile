VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := ohosign

PERMS_URLS := https://raw.gitcode.com/openharmony/security_access_token/raw/master/services/accesstokenmanager/permission_definitions.json \
	https://gitcode.com/api/v5/repos/openharmony/security_access_token/raw/services/accesstokenmanager/permission_definitions.json \
	https://api.gitcode.com/api/v5/repos/openharmony/security_access_token/raw/services/accesstokenmanager/permission_definitions.json
PERMS_FILE := resources/permission_definitions.json

.PHONY: all build run test vet fmt update-perms sign-tool dist linux darwin windows hooks clean help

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

dist: update-perms
	@$(MAKE) --no-print-directory linux darwin windows

linux:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-linux-x64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-linux-arm64 .

darwin:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-darwin-x64 .
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-darwin-arm64 .

windows:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-windows-x64.exe .
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-windows-arm64.exe .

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

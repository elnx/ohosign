BINARY_NAME := ohosign
VERSION := 1.0.0
LDFLAGS := -ldflags="-s -w -X main.version=$(VERSION)"
DIST := dist

PERMS_URL := https://raw.gitcode.com/openharmony/security_access_token/raw/master/services/accesstokenmanager/permission_definitions.json
PERMS_FILE := resources/permission_definitions.json

.PHONY: all build build-win build-linux build-darwin build-sign-tool update-perms format clean run test vet help

all: build

update-perms:
	@echo "Checking permission definitions..."
	@tmp=$$(mktemp); \
	if curl -sL --connect-timeout 10 "$(PERMS_URL)" -o $$tmp 2>/dev/null; then \
		if [ -s $$tmp ] && cmp -s $$tmp "$(PERMS_FILE)"; then \
			echo "  Up to date."; \
		elif [ -s $$tmp ]; then \
			mv $$tmp "$(PERMS_FILE)"; \
			echo "  Updated $(PERMS_FILE)."; \
		else \
			echo "  WARNING: empty response, skipping."; \
		fi; \
	else \
		echo "  WARNING: fetch failed, using existing."; \
	fi; \
	rm -f $$tmp

build: update-perms
	@echo "Building for current OS..."
	go build $(LDFLAGS) -o $(DIST)/$(BINARY_NAME) .

build-win: update-perms
	@echo "Building for Windows amd64..."
	GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o $(DIST)/$(BINARY_NAME).exe .

build-linux: update-perms
	@echo "Building for Linux amd64..."
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(DIST)/$(BINARY_NAME)-linux .

build-darwin: update-perms
	@echo "Building for macOS amd64..."
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(DIST)/$(BINARY_NAME)-darwin .

build-all: build-win build-linux build-darwin
	@echo "All builds completed."

build-sign-tool:
	@echo "Building hap-sign-tool..."
	go build $(LDFLAGS) -o $(DIST)/hap-sign-tool ./cmd/hap-sign-tool

clean:
	@echo "Cleaning up..."
	rm -rf $(DIST)
	rm -f *-signed.hap *-profile.json *-profile.p7b out.hap
	@echo "Cleaned."

run:
	@go run . $(ARGS)

format:
	@echo "Formatting Go code..."
	@gofmt -l -w *.go hapsigntool/*.go cmd/hap-sign-tool/*.go

test:
	@go test -v ./...

vet:
	@go vet ./...

help:
	@echo "Available targets:"
	@echo "  build        - Update perms + build for current OS"
	@echo "  build-win    - Update perms + build for Windows amd64"
	@echo "  build-linux  - Update perms + build for Linux amd64"
	@echo "  build-darwin - Update perms + build for macOS amd64"
	@echo "  build-all    - Build for all platforms"
	@echo "  update-perms - Fetch latest permission_definitions.json"
	@echo "  clean        - Remove build artifacts"
	@echo "  run ARGS=... - Run with arguments"
	@echo "  format       - Format Go code with gofmt"
	@echo "  test         - Run tests"
	@echo "  vet          - Run go vet"
	@echo "  help         - Show this help"

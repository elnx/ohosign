BINARY_NAME := ohosign
VERSION := 1.0.0
LDFLAGS := -ldflags="-s -w -X main.version=$(VERSION)"

.PHONY: all build build-win build-linux build-darwin clean run test help

all: build

build:
	@echo "Building for current OS..."
	go build $(LDFLAGS) -o $(BINARY_NAME) .

build-win:
	@echo "Building for Windows amd64..."
	GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o $(BINARY_NAME).exe .

build-linux:
	@echo "Building for Linux amd64..."
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BINARY_NAME)-linux .

build-darwin:
	@echo "Building for macOS amd64..."
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BINARY_NAME)-darwin .

build-all: build-win build-linux build-darwin
	@echo "All builds completed."

clean:
	@echo "Cleaning up..."
	rm -f $(BINARY_NAME) $(BINARY_NAME).exe $(BINARY_NAME)-linux $(BINARY_NAME)-darwin
	rm -f *-signed.hap *-profile.json *-profile.p7b out.hap
	@echo "Cleaned."

run:
	@go run . $(ARGS)

test:
	@go test -v ./...

vet:
	@go vet ./...

help:
	@echo "Available targets:"
	@echo "  build        - Build for current OS"
	@echo "  build-win    - Build for Windows amd64"
	@echo "  build-linux  - Build for Linux amd64"
	@echo "  build-darwin - Build for macOS amd64"
	@echo "  build-all    - Build for all platforms"
	@echo "  clean        - Remove build artifacts"
	@echo "  run ARGS=... - Run with arguments"
	@echo "  test         - Run tests"
	@echo "  vet          - Run go vet"
	@echo "  help         - Show this help"

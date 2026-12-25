# Одна точка входа для сборки, линта и тестов. CI вызывает только make-цели.
GO ?= go

GOLANGCI_LINT_PACKAGE ?= github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.6.1
GOFUMPT_PACKAGE ?= mvdan.cc/gofumpt@v0.9.2
GOVULNCHECK_PACKAGE ?= golang.org/x/vuln/cmd/govulncheck@v1.1.4

EXECUTABLE ?= vpn
LDFLAGS ?= -s -w
GOTESTFLAGS ?=

GO_SOURCES := $(shell find . -type f -name '*.go' -not -path './build/*')

.PHONY: all
all: build

.PHONY: help
help:
	@echo "Make Routines:"
	@echo " - build                 build the binary"
	@echo " - fmt / fmt-check       format Go (gofumpt) sources"
	@echo " - lint                  golangci-lint + go vet"
	@echo " - test                  unit tests"
	@echo " - checks                tidy-check, fmt-check, security-check"
	@echo " - image                 build both container targets (web, node)"

.PHONY: build
build: $(EXECUTABLE)

$(EXECUTABLE): $(GO_SOURCES) go.mod go.sum
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $@ .

.PHONY: deps
deps:
	$(GO) mod download

.PHONY: clean
clean:
	rm -rf $(EXECUTABLE) data tmp coverage.out

.PHONY: fmt
fmt:
	$(GO) run $(GOFUMPT_PACKAGE) -w .

.PHONY: fmt-check
fmt-check:
	@diff=$$($(GO) run $(GOFUMPT_PACKAGE) -l .); \
	if [ -n "$$diff" ]; then echo "Please run 'make fmt':"; echo "$$diff"; exit 1; fi

.PHONY: lint
lint: lint-go lint-go-vet

.PHONY: lint-go
lint-go:
	$(GO) run $(GOLANGCI_LINT_PACKAGE) run

.PHONY: lint-go-vet
lint-go-vet:
	$(GO) vet ./...

.PHONY: checks
checks: tidy-check fmt-check security-check

.PHONY: tidy
tidy:
	$(GO) mod tidy

.PHONY: tidy-check
tidy-check: tidy
	@git diff --exit-code go.mod go.sum || (echo "Please run 'make tidy' and commit the result" && exit 1)

.PHONY: security-check
security-check:
	$(GO) run $(GOVULNCHECK_PACKAGE) ./...

.PHONY: test
test:
	$(GO) test $(GOTESTFLAGS) ./...

.PHONY: coverage
coverage:
	$(GO) test -coverpkg=./... -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

.PHONY: image
image:
	docker build --target web -t git.cu3rd.ru/cu3rd/vpn-web:dev .
	docker build --target node -t git.cu3rd.ru/cu3rd/vpn-node:dev .

.PHONY: pr-go
pr-go: deps lint checks test

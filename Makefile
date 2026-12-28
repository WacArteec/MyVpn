# Одна точка входа для сборки, линта, тестов и доставки. CI вызывает только
# make-цели: .forgejo/workflows/ci.yml не содержит команд вне этого файла.
GO ?= go

GOLANGCI_LINT_PACKAGE ?= github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.6.1
GOFUMPT_PACKAGE ?= mvdan.cc/gofumpt@v0.9.2
GOVULNCHECK_PACKAGE ?= golang.org/x/vuln/cmd/govulncheck@v1.1.4

EXECUTABLE ?= vpn
LDFLAGS ?= -s -w
GOTESTFLAGS ?=

# Образы. Тег — sha коммита: агент сверяет свою версию с панелью по 40 hex
# (heartbeat), короткий тег вроде `latest` там не проходит.
REGISTRY ?= git.cu3rd.ru/cu3rd
IMAGE_TAG ?= dev

# Компоненты и приложения, которые из них раскатываются (см. .ci/apps.json).
DETECT_BASE ?= origin/master
DETECT_HEAD ?= HEAD

GO_SOURCES := $(shell find . -type f -name '*.go' -not -path './build/*')

.PHONY: all
all: build

.PHONY: help
help:
	@echo "Make Routines:"
	@echo " - pr                    CI gate: fmt-check, vet, test"
	@echo " - build                 build the binary"
	@echo " - build-web/node        build the container target (VERSION=IMAGE_TAG)"
	@echo " - publish-web/node      login, build and push the image (CI)"
	@echo " - image                 build both container targets"
	@echo " - fmt / fmt-check       format Go (gofumpt) sources"
	@echo " - lint                  golangci-lint + go vet"
	@echo " - test                  unit tests"
	@echo " - checks                tidy-check, fmt-check, security-check"
	@echo " - components            printed component map (web / node)"
	@echo " - detect                what CI would rebuild and deliver for a diff"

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

# То же, что гоняет CI на каждый PR и пуш в master. Полный набор (линтер и
# govulncheck) — в pr-go: он медленнее, поэтому локально по желанию.
.PHONY: pr
pr: fmt-check lint-go-vet test

.PHONY: pr-go
pr-go: deps lint checks test

.PHONY: coverage
coverage:
	$(GO) test -coverpkg=./... -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

# --- образы ---
# Один Dockerfile, два таргета: панель (web) и агент узла (node). Цель — имя
# компонента из .ci/apps.json, поэтому новая цель в CI — это строка в матрице,
# а не новый шаг.

.PHONY: build-web
build-web:
	docker build --target web --build-arg VERSION=$(IMAGE_TAG) \
		-t $(REGISTRY)/vpn-web:$(IMAGE_TAG) .

.PHONY: build-node
build-node:
	docker build --target node --build-arg VERSION=$(IMAGE_TAG) \
		-t $(REGISTRY)/vpn-node:$(IMAGE_TAG) .

.PHONY: image
image: build-web build-node

# Логин отдельной целью: токен приходит из env (Actions secret), поэтому в
# выводе make его нет — рецепт заглушён через @.
.PHONY: registry-login
registry-login:
	@test -n "$$REGISTRY_TOKEN" || { echo "REGISTRY_TOKEN is empty" >&2; exit 1; }
	@printf '%s' "$$REGISTRY_TOKEN" | docker login $(REGISTRY) --username "$$REGISTRY_USER" --password-stdin

.PHONY: publish-web
publish-web: registry-login build-web
	docker push $(REGISTRY)/vpn-web:$(IMAGE_TAG)

.PHONY: publish-node
publish-node: registry-login build-node
	docker push $(REGISTRY)/vpn-node:$(IMAGE_TAG)

# --- детект изменённых компонентов ---
.PHONY: components
components:
	@python3 .ci/changes.py --list

.PHONY: detect
detect:
	@python3 .ci/changes.py --base $(DETECT_BASE) --head $(DETECT_HEAD)

# XRAY_BIN points at the matching release binary. This validates both rendered
# inbound and client configs with xray’s own parser, not a shadow schema.
.PHONY: xray-config-check
xray-config-check:
	@test -n "$(XRAY_BIN)" || (echo "Set XRAY_BIN=/path/to/xray"; exit 1)
	XRAY_BIN="$(XRAY_BIN)" $(GO) test ./services/protocol/vless/ -run TestConfigsAcceptedByXray -count=1

LAB := docker compose -f deploy/local/compose.yaml

.PHONY: dev down logs test-e2e test-docker
dev:
	$(LAB) up -d --force-recreate

down:
	$(LAB) down

logs:
	$(LAB) logs -f

test-e2e:
	sh tests/e2e/cascade.sh

test-docker:
	docker run --rm -v "$(CURDIR):/src:ro" -w /src -v myvpn-mod:/go/pkg/mod -v myvpn-cache:/root/.cache/go-build golang:1.26-alpine go test ./...

.PHONY: test-cascade
test-cascade:
	sh tests/e2e/panel.sh

.PHONY: test-stack
test-stack: prod-image
	sh tests/e2e/stack.sh

.PHONY: prod-image check-deploy
prod-image:
	sh deploy/production/build.sh

check-deploy:
	sh deploy/production/check.sh

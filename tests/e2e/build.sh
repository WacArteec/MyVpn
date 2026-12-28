#!/bin/sh
set -eu
docker run --rm -v "$PWD:/src:ro" -w /src -v myvpn-mod:/go/pkg/mod \
  -v myvpn-cache:/root/.cache/go-build -v "$1:/out" -e CGO_ENABLED=0 \
  golang:1.26-alpine go build -o /out/ ./tests/e2e/stack ./tests/e2e/resolver

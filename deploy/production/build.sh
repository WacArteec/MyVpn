#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
version=$(git rev-parse HEAD)
if ! git diff --quiet HEAD; then version="$version-dirty"; fi
docker run --rm -v "$PWD:/src:ro" -w /src -v myvpn-mod:/go/pkg/mod \
  -v myvpn-cache:/root/.cache/go-build -v "$out:/out" -e CGO_ENABLED=0 \
  golang:1.26-alpine go build -ldflags "-s -w -X git.cu3rd.ru/cu3rd/vpn/modules/setting.Version=$version" -o /out/vpn .
docker build -f deploy/production/Dockerfile -t "myvpn:$version" -t myvpn:local "$out"
docker run --rm --network none myvpn:local --version

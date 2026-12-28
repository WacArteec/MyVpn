#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
# Only inspect this checkout. An extracted ZIP may be inside another repository.
if [ -e .git ] && command -v git >/dev/null 2>&1 && version=$(git rev-parse --verify HEAD 2>/dev/null); then
    if ! git diff --quiet HEAD; then version="$version-dirty"; fi
else
    # Stable source fingerprint, independent of extraction time and permissions.
    find cmd models modules routers services web -type f -print0 > "$out/files"
    printf '%s\0' main.go go.mod go.sum deploy/production/Dockerfile deploy/production/build.sh >> "$out/files"
    LC_ALL=C sort -z "$out/files" > "$out/sorted"
    xargs -0 sha256sum < "$out/sorted" > "$out/hashes"
    digest=$(sha256sum "$out/hashes")
    version="zip-$(printf '%.40s' "$digest")"
fi
docker run --rm -v "$PWD:/src:ro" -w /src -v myvpn-mod:/go/pkg/mod \
  -v myvpn-cache:/root/.cache/go-build -v "$out:/out" -e CGO_ENABLED=0 \
  golang:1.26-alpine go build -buildvcs=false -ldflags "-s -w -X git.cu3rd.ru/cu3rd/vpn/modules/setting.Version=$version" -o /out/vpn .
docker build -f deploy/production/Dockerfile -t "myvpn:$version" -t myvpn:local "$out"
docker run --rm --network none myvpn:local --version

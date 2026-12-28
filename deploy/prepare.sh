#!/bin/sh
# Run from the extracted source tree on Linux or WSL2.
set -eu
cd "$(dirname "$0")/.."
umask 077
sh deploy/production/check.sh
sh deploy/production/build.sh
out=$(mktemp -d ./myvpn-bundle.XXXXXXXX)
docker save -o "$out/myvpn.tar" myvpn:local
# Only ship runtime templates. Never copy a local panel.env or node.env.
tar -cf "$out/production.tar" -C deploy production/panel.yaml production/node.yaml \
    production/entry.yaml production/panel.env.example production/node.env.example
(cd "$out" && sha256sum myvpn.tar production.tar > SHA256SUMS)
printf 'Bundle ready: %s\n' "$out"

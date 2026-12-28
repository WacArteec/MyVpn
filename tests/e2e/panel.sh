#!/bin/sh
set -eu
MYVPN_TMP=$(mktemp -d)
export MYVPN_TMP
export COMPOSE_PROJECT_NAME=myvpn-panel-test
export COMPOSE_FILE="$PWD/deploy/local/compose.yaml:$PWD/deploy/local/panel.yaml"
cleanup() {
    docker compose logs --tail 4 ru nl client || true
    docker compose down -t 1
    rm -rf -- "$MYVPN_TMP"
}
trap cleanup EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=site.test -keyout "$MYVPN_TMP/key.pem" -out "$MYVPN_TMP/cert.pem"
cat "$MYVPN_TMP/key.pem" "$MYVPN_TMP/cert.pem" > "$MYVPN_TMP/tls.pem"
docker run --rm -v "$PWD:/src:ro" -w /src -v myvpn-mod:/go/pkg/mod \
    -v myvpn-cache:/root/.cache/go-build -v "$MYVPN_TMP:/lab" -e MYVPN_LAB_OUTPUT=/lab \
    golang:1.26-alpine go test -count=1 -run '^TestCascadeAPI$' ./routers
# Restrict the test-only direct exit to the internal HTTP fixture.
python3 - "$MYVPN_TMP/nl.json" <<'PY'
import json
import sys
from pathlib import Path
path = Path(sys.argv[1])
config = json.loads(path.read_text())
fixture = json.loads(Path("deploy/local/isp.json").read_text())
fixture["inbounds"][0]["settings"] = {"auth": "password", "accounts": [{"user": "lab", "pass": "test-secret"}]}
path.with_name("isp.json").write_text(json.dumps(fixture))
direct = next(o for o in config["outbounds"] if o["tag"] == "direct")
direct["settings"] = fixture["outbounds"][0]["settings"]
tmp = path.with_suffix(".tmp")
tmp.write_text(json.dumps(config))
tmp.replace(path)
PY
sh tests/e2e/cascade.sh

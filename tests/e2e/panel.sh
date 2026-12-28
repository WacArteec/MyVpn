#!/bin/sh
set -eu
MYVPN_TMP=$(mktemp -d)
export MYVPN_TMP
export COMPOSE_PROJECT_NAME=myvpn-panel-test
export COMPOSE_FILE="$PWD/deploy/local/compose.yaml:$PWD/deploy/local/panel.yaml"
cleanup() {
    docker compose logs --tail 8 ru nl client isp dns-nl dns-isp || true
    docker compose down -t 1
    rm -rf -- "$MYVPN_TMP"
}
trap cleanup EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=site.test -keyout "$MYVPN_TMP/key.pem" -out "$MYVPN_TMP/cert.pem"
cat "$MYVPN_TMP/key.pem" "$MYVPN_TMP/cert.pem" > "$MYVPN_TMP/tls.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=dns.test -addext "subjectAltName=IP:172.30.251.11" \
    -keyout "$MYVPN_TMP/dns.key" -out "$MYVPN_TMP/dns.crt"
cat "$MYVPN_TMP/dns.key" "$MYVPN_TMP/dns.crt" > "$MYVPN_TMP/dns.pem"
docker run --rm -v "$PWD:/src:ro" -w /src -v myvpn-mod:/go/pkg/mod \
    -v myvpn-cache:/root/.cache/go-build -v "$MYVPN_TMP:/lab" -e MYVPN_LAB_OUTPUT=/lab \
    golang:1.26-alpine go test -count=1 -run '^TestCascadeAPI$' ./routers
docker run --rm -v "$PWD:/src:ro" -w /src -v myvpn-mod:/go/pkg/mod \
    -v myvpn-cache:/root/.cache/go-build -v "$MYVPN_TMP:/lab" \
    golang:1.26-alpine go build -o /lab/resolver ./tests/e2e/resolver
# Restrict the test-only direct exit to the internal HTTP fixture.
python3 - "$MYVPN_TMP/nl.json" <<'PY'
import json
import sys
from pathlib import Path
path = Path(sys.argv[1])
fixture = json.loads(Path("deploy/local/isp.json").read_text())
fixture["inbounds"][0]["settings"] = {"udp": True, "auth": "password", "accounts": [{"user": "lab", "pass": "test-secret"}]}
fixture["dns"] = {"servers": ["172.30.251.12"], "queryStrategy": "UseIPv4"}
settings = fixture["outbounds"][0]["settings"]
fixture["outbounds"][0]["streamSettings"] = {"sockopt": {"domainStrategy": "ForceIPv4"}}
settings["firewall"][0]["ip"].append("172.30.251.12/32")
path.with_name("isp.json").write_text(json.dumps(fixture))
settings["firewall"][0]["ip"][-1] = "172.30.251.11/32"
for file in (path, path.with_name("tcp-only.json")):
    config = json.loads(file.read_text())
    direct = next(o for o in config["outbounds"] if o["tag"] == "direct")
    direct["settings"] = {"firewall": settings["firewall"]}
    tmp = file.with_suffix(".tmp")
    tmp.write_text(json.dumps(config))
    tmp.replace(file)
PY
export CHECK_UDP=yes
sh tests/e2e/cascade.sh
probe() { docker compose run --no-deps --rm -T probe "$@"; }
# Uncached name during isolated loss of the ISP resolver.
docker compose stop -t 1 dns-isp
probe fresh.ai.test=blocked fresh.web.test=nl
docker compose start dns-isp
probe fresh.ai.test=isp nested.fresh.ai.test=isp
# A listening SOCKS server with a rotated password must not cause direct fallback.
mv "$MYVPN_TMP/isp.json" "$MYVPN_TMP/valid.json"
sed 's/test-secret/rotated-password/g' "$MYVPN_TMP/valid.json" > "$MYVPN_TMP/isp.json"
docker compose up -d --force-recreate isp
probe web.test=nl ai.test=blocked udp:ai.test=blocked web.test=nl
docker compose exec -T target python - <<'PY'
import socket
for password, valid in [(b"test-secret", False), (b"rotated-password", True)]:
    with socket.create_connection(("isp", 1080), timeout=3) as sock:
        sock.sendall(bytes([5, 1, 2]))
        assert sock.recv(2, socket.MSG_WAITALL) == bytes([5, 2])
        sock.sendall(bytes([1, 3]) + b"lab" + bytes([len(password)]) + password)
        reply = sock.recv(2, socket.MSG_WAITALL)
        assert (reply == bytes([1, 0])) == valid, reply
print("SOCKS password rotation verified")
PY
mv "$MYVPN_TMP/valid.json" "$MYVPN_TMP/isp.json"
docker compose up -d --force-recreate isp
probe ai.test=isp udp:ai.test=isp
mv "$MYVPN_TMP/tcp-only.json" "$MYVPN_TMP/nl.json"
docker compose up -d --force-recreate nl
docker compose run --rm -T probe ai.test=isp udp:web.test=nl udp:ai.test=blocked
docker compose logs dns-nl | grep -q 'OK web.test UDP'
docker compose logs dns-nl | grep -q 'OK web.test DoH'
docker compose logs dns-isp | grep -q 'OK ai.test'
if docker compose logs dns-nl dns-isp | grep -q WRONG; then exit 1; fi

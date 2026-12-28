#!/bin/sh
set -eu
export LAB=$(mktemp -d)
export BIN="$PWD/tmp/stack" COMPOSE_FILE="$PWD/deploy/stack/compose.yaml"
export COMPOSE_PROJECT_NAME="myvpn-stack-$$"
mkdir -p "$LAB/profile" "$BIN"
for name in SESSION_KEY DB_PASS RU_TOKEN NL_TOKEN FEED_TOKEN; do
    export "$name=$(openssl rand -hex 32)"
done
export ENC_KEY=$(openssl rand -base64 32)
cleanup() {
    docker compose logs --tail 8 seed panel ru nl client fetch | sed "s/$FEED_TOKEN/REDACTED/g" || true
    docker compose down -t 2 -v
    rm -rf -- "$LAB"
}
trap cleanup EXIT
sh tests/e2e/build.sh "$BIN"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=site.test -addext "subjectAltName=DNS:site.test" -keyout "$LAB/key" -out "$LAB/cert"
cat "$LAB/key" "$LAB/cert" > "$LAB/tls.pem"
chmod 644 "$LAB/key"
sed 's/"auth": "noauth"/"auth": "noauth", "udp": true/' deploy/local/isp.json > "$LAB/isp.json"
docker compose up -d
probe() { docker compose run --no-deps --rm -T probe "$@"; }
probe web.test=nl ai.test=isp udp:172.30.251.10=nl udp:ai.test=blocked
probe parallel
for n in $(seq 1 24); do
    status=$(docker compose exec -T db psql -U lab -Atc "SELECT stats_ok AND socks_ok AND direct_bytes>0 AND proxy_bytes>0 FROM cascade_reports")
    if [ "$status" = t ]; then break; fi
    sleep 2
done
docker compose exec -T db psql -U lab -c "SELECT * FROM cascade_reports"
test "$status" = t
docker compose exec -T db psql -U lab -c 'SELECT bytes_up,bytes_down FROM subscriptions'
test "$(docker compose exec -T db psql -U lab -Atc 'SELECT bytes_up>0 AND bytes_down>0 FROM subscriptions')" = t
docker compose stop -t 2 panel
probe web.test=nl ai.test=isp
docker compose up -d --no-deps --wait panel
docker compose exec -T db psql -U lab -v ON_ERROR_STOP=1 -c "UPDATE subscriptions SET enabled=false"
# Wait for the agent to observe revocation via its normal 15s refresh.
sleep 18
probe web.test=blocked ai.test=blocked
# An old URL must not deliver fresh credentials after revocation.
docker compose run --rm --no-deps -T fetch python - <<'PY'
import os
import urllib.request
from urllib.error import HTTPError
for agent in ("Mihomo", "Xray"):
    req = urllib.request.Request("http://panel:3000/s/" + os.environ["FEED_TOKEN"],
                                 headers={"User-Agent": agent})
    try:
        urllib.request.urlopen(req, timeout=5).close()
    except HTTPError as exc:
        assert exc.code in (403, 404), exc.code
        print(agent, "revoked", exc.code)
    else:
        raise SystemExit("disabled subscription still available")
PY
# Re-enable without reimporting the cached client configuration.
docker compose exec -T db psql -U lab -v ON_ERROR_STOP=1 -c "UPDATE subscriptions SET enabled=true"
probe web.test=nl ai.test=isp

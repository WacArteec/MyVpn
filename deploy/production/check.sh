#!/bin/sh
set -eu
cd "$(dirname "$0")"
export DB_PASSWORD=test VPN_APP_URL=https://panel.invalid VPN_SECRET_KEY=test VPN_ENC_KEYS=test VPN_SUPERADMIN=test
export VPN_OIDC_CLIENT_ID=test VPN_OIDC_CLIENT_SECRET=test VPN_OIDC_AUTH_URL=https://id.invalid/auth
export VPN_OIDC_TOKEN_URL=https://id.invalid/token VPN_OIDC_USERINFO_URL=https://id.invalid/userinfo
export VPN_PANEL_URL=https://panel.invalid VPN_NODE_TOKEN=test TLS_DIR=/etc/myvpn/tls
docker compose -f panel.yaml config --quiet
docker compose -f node.yaml config --quiet
docker compose -f node.yaml -f entry.yaml config --quiet

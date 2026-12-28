#!/bin/sh
set -eu
cd "$(dirname "$0")/../../deploy/local"
lab() { docker compose "$@"; }
probe() { lab run --rm -T probe "$@"; }
healthy() {
    probe web.test=nl ai.test=isp
    if [ "${CHECK_UDP:-}" = yes ]; then probe udp:web.test=nl udp:ai.test=isp; fi
}
trap 'lab up -d' EXIT
lab up -d --force-recreate
healthy
if [ "${CHECK_UDP:-}" = yes ]; then
    # These cold names also resolve via Docker. A system DNS fallback would succeed.
    lab stop -t 1 dns-nl
    probe cold.web.test=blocked cold.ai.test=isp
    lab start dns-nl
    probe cold.web.test=nl
fi
lab stop -t 1 isp
probe web.test=nl ai.test=blocked web.test=nl
if [ "${CHECK_UDP:-}" = yes ]; then probe udp:web.test=nl udp:ai.test=blocked; fi
lab start isp
healthy
lab stop -t 1 nl
probe web.test=blocked ai.test=blocked
if [ "${CHECK_UDP:-}" = yes ]; then probe udp:web.test=blocked udp:ai.test=blocked; fi
lab start nl
healthy
lab restart -t 1 ru
healthy

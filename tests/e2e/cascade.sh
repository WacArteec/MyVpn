#!/bin/sh
set -eu
cd "$(dirname "$0")/../../deploy/local"
lab() { docker compose "$@"; }
probe() { lab run --rm -T probe "$@"; }
healthy() { probe web.test=nl ai.test=isp; }
trap 'lab up -d' EXIT
lab up -d --force-recreate
healthy
lab stop -t 1 isp
probe web.test=nl ai.test=blocked web.test=nl
lab start isp
healthy
lab stop -t 1 nl
probe web.test=blocked ai.test=blocked
lab start nl
healthy
lab restart -t 1 ru
healthy

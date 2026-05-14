#!/usr/bin/env bash
# Acceptance harness covering spec acceptance criteria 2–5.
#
# 1. Brings up dockerized PowerDNS.
# 2. Builds + starts pdns-acme-proxy with two scoped keys.
# 3. Creates example.com. in pdns directly (using the master key, simulating
#    the operator's one-time zone setup).
# 4. Runs curl-based assertions for criteria 2–5.
# 5. Tears everything down.
#
# Run from repo root:  make acceptance

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ACC="$ROOT/examples/acceptance"
LOG="$ACC/proxy.log"
CONFIG="$ACC/config.yaml"

APP1_KEY="app1-key-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
APP2_KEY="app2-key-bbbbbbbbbbbbbbbbbbbbbbbbbbbb"
MASTER="the-real-pdns-master-key-acceptance"

PROXY_URL="http://127.0.0.1:18081"
PDNS_URL="http://127.0.0.1:18082"

PROXY_PID=""
cleanup() {
  local rc=$?
  set +e
  if [ -n "$PROXY_PID" ] && kill -0 "$PROXY_PID" 2>/dev/null; then
    kill "$PROXY_PID" 2>/dev/null
    wait "$PROXY_PID" 2>/dev/null
  fi
  (cd "$ACC" && docker compose down -v >/dev/null 2>&1)
  exit $rc
}
trap cleanup EXIT INT TERM

note() { printf '\033[1;36m[acceptance]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; exit 1; }
ok()   { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }

curl_status() {
  curl -s -o /dev/null -w '%{http_code}' "$@"
}

wait_for() {
  local url=$1 want=$2 tries=$3
  for _ in $(seq 1 "$tries"); do
    code=$(curl_status -H "X-API-Key: $MASTER" "$url" || true)
    if [ "$code" = "$want" ]; then return 0; fi
    sleep 1
  done
  return 1
}

# -----------------------------------------------------------------------------
note "building proxy binary"
(cd "$ROOT" && go build -o bin/pdns-acme-proxy ./cmd/pdns-acme-proxy)

note "bringing up dockerized pdns"
(cd "$ACC" && docker compose up -d >/dev/null)

note "waiting for pdns API to respond"
wait_for "$PDNS_URL/api/v1/servers/localhost/zones" 200 30 \
  || fail "pdns did not come up"

note "creating example.com. zone in pdns directly (operator one-time setup)"
curl -s -f -X POST "$PDNS_URL/api/v1/servers/localhost/zones" \
  -H "X-API-Key: $MASTER" -H 'Content-Type: application/json' \
  -d '{"name":"example.com.","kind":"Native","nameservers":["ns1.example.com.","ns2.example.com."]}' \
  >/dev/null \
  || fail "could not create example.com. zone in pdns"

note "starting proxy on 127.0.0.1:18081"
chmod 600 "$CONFIG"
"$ROOT/bin/pdns-acme-proxy" -config "$CONFIG" >"$LOG" 2>&1 &
PROXY_PID=$!

note "waiting for proxy /healthz"
for _ in $(seq 1 10); do
  if [ "$(curl_status "$PROXY_URL/healthz")" = "200" ]; then break; fi
  sleep 1
done
[ "$(curl_status "$PROXY_URL/healthz")" = "200" ] || fail "proxy did not start"
ok "proxy is up"

# -----------------------------------------------------------------------------
# Criterion 2: app1's key cannot touch app2's record.
note "criterion 2: app1 attempts to PATCH app2's record → 403"
code=$(curl_status -X PATCH "$PROXY_URL/api/v1/servers/localhost/zones/example.com." \
  -H "X-API-Key: $APP1_KEY" -H 'Content-Type: application/json' \
  -d '{"rrsets":[{"name":"_acme-challenge.app2.example.com.","type":"TXT","changetype":"REPLACE","ttl":60,"records":[{"content":"\"x\"","disabled":false}]}]}')
[ "$code" = "403" ] || fail "expected 403, got $code"
ok "criterion 2 passes (got 403)"

# -----------------------------------------------------------------------------
# Criterion 3: cannot use proxy as a general pdns API (create zone via proxy).
note "criterion 3: app1 attempts to create a new zone via proxy → 403"
code=$(curl_status -X POST "$PROXY_URL/api/v1/servers/localhost/zones" \
  -H "X-API-Key: $APP1_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"evil.example.","kind":"Native","nameservers":["a.example."]}')
[ "$code" = "403" ] || fail "expected 403, got $code"
ok "criterion 3 passes (got 403)"

# -----------------------------------------------------------------------------
# Sanity: app1 PATCHing its own record succeeds.
note "sanity: app1 PATCHes its own record → 2xx"
code=$(curl_status -X PATCH "$PROXY_URL/api/v1/servers/localhost/zones/example.com." \
  -H "X-API-Key: $APP1_KEY" -H 'Content-Type: application/json' \
  -d '{"rrsets":[{"name":"_acme-challenge.app1.example.com.","type":"TXT","changetype":"REPLACE","ttl":60,"records":[{"content":"\"hello\"","disabled":false}]}]}')
case "$code" in
  2*) ok "sanity passes (got $code)";;
  *) fail "expected 2xx, got $code; check $LOG";;
esac

# -----------------------------------------------------------------------------
# Criterion 4: SIGHUP-revoke a key, next request is rejected.
note "criterion 4: revoke app1 via config edit + SIGHUP"
cp "$CONFIG" "$CONFIG.bak"
cat >"$CONFIG" <<EOF
listen: "127.0.0.1:18081"
upstream:
  url: "$PDNS_URL"
  master_key: "$MASTER"
log_level: "info"
apps:
  - name: "app2"
    key: "$APP2_KEY"
    allowed_records:
      - name: "_acme-challenge.app2.example.com."
        type: "TXT"
EOF
chmod 600 "$CONFIG"

kill -HUP "$PROXY_PID"
sleep 1
code=$(curl_status -H "X-API-Key: $APP1_KEY" "$PROXY_URL/api/v1/servers/localhost/zones")
[ "$code" = "401" ] || fail "after SIGHUP, app1 should be 401, got $code"
ok "criterion 4 passes (got 401 after reload)"
# restore for the next run
mv "$CONFIG.bak" "$CONFIG"

# -----------------------------------------------------------------------------
# Criterion 5: logs contain no key values.
note "criterion 5: logs contain enough info to debug; no key ever appears"
if grep -F -- "$APP1_KEY" "$LOG" || grep -F -- "$APP2_KEY" "$LOG" || grep -F -- "$MASTER" "$LOG"; then
  fail "a key value leaked into the log file"
fi
grep -q '"deny_reason":"record_not_allowed"' "$LOG" || fail "expected record_not_allowed denial in log"
grep -q '"deny_reason":"endpoint_not_supported"' "$LOG" || fail "expected endpoint_not_supported denial in log"
grep -q '"deny_reason":"unknown_key"' "$LOG" || fail "expected unknown_key denial in log"
grep -q '"app":"app1"' "$LOG" || fail "expected app1 to appear in log"
ok "criterion 5 passes (logs have deny_reasons and no keys)"

note "all acceptance criteria 2–5 passed"

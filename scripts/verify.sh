#!/bin/bash
# ClawDetect - Verification Script
# Verifies dashboard + API + scan-log wiring in read-only mode.
# Exit codes: 0=healthy, 1=warnings, 2=failed

set -uo pipefail

OPENCLAW_DIR="${OPENCLAW_HOME:-$HOME/.openclaw}"
LOG_FILE="$OPENCLAW_DIR/logs/security-scan.log"
BASE_URL="${OPENCLAW_DASHBOARD_URL:-http://127.0.0.1:18800}"

PASS=0
WARN=0
FAIL=0

say() { printf "%s\n" "$1"; }
pass() { PASS=$((PASS + 1)); say "PASS: $1"; }
warn() { WARN=$((WARN + 1)); say "WARN: $1"; }
fail() { FAIL=$((FAIL + 1)); say "FAIL: $1"; }

check_cmd() {
  local cmd="$1"
  if command -v "$cmd" >/dev/null 2>&1; then
    pass "Dependency available: $cmd"
  else
    fail "Missing dependency: $cmd"
  fi
}

http_code() {
  local url="$1"
  curl -sS -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || echo "000"
}

http_body() {
  local url="$1"
  curl -sS "$url" 2>/dev/null || true
}

has_json_key() {
  local key="$1"
  local content="$2"
  echo "$content" | grep -q "\"$key\""
}

say "========================================"
say "OPENCLAW SECURITY VERIFY"
say "Target: $BASE_URL"
say "Time:   $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
say "========================================"
say ""

# 1) Dependencies
check_cmd node
check_cmd curl

# 2) Server reachability
STATUS_CODE="$(http_code "$BASE_URL/api/status")"
if [ "$STATUS_CODE" = "200" ]; then
  pass "Dashboard API reachable at /api/status"
else
  fail "Dashboard is not reachable at $BASE_URL (expected /api/status=200, got $STATUS_CODE). Start it with: node dashboard/server.js"
fi

# 3) Route checks
for route in "/" "/dashboard" "/about" "/api/scan" "/api/status" "/api/help"; do
  CODE="$(http_code "$BASE_URL$route")"
  if [ "$CODE" = "200" ]; then
    pass "Route OK: $route"
  else
    fail "Route failed: $route (HTTP $CODE)"
  fi
done

# 4) About page content check
ABOUT_HTML="$(http_body "$BASE_URL/about")"
if echo "$ABOUT_HTML" | grep -qi "What this dashboard is actually watching"; then
  pass "About page content loaded"
else
  warn "About page loaded but expected heading not found"
fi

# 5) API payload shape
STATUS_JSON="$(http_body "$BASE_URL/api/status")"
if has_json_key "uptime" "$STATUS_JSON" && has_json_key "ioc" "$STATUS_JSON"; then
  pass "Status API payload looks valid"
else
  fail "Status API payload missing expected keys"
fi

SCAN_JSON="$(http_body "$BASE_URL/api/scan")"
if has_json_key "history" "$SCAN_JSON"; then
  pass "Scan API payload looks valid"
else
  fail "Scan API payload missing expected key: history"
fi

# 6) Scan log sanity
if [ -f "$LOG_FILE" ]; then
  if grep -q "SCAN COMPLETE:" "$LOG_FILE"; then
    pass "Scan log exists and includes scan summary"
  else
    warn "Scan log exists but no 'SCAN COMPLETE' marker yet"
  fi
else
  warn "No scan log found at $LOG_FILE. Run: ./scripts/scan.sh"
fi

say ""
say "========================================"
say "Verification Summary"
say "PASS: $PASS"
say "WARN: $WARN"
say "FAIL: $FAIL"
say "========================================"

if [ "$FAIL" -gt 0 ]; then
  exit 2
fi
if [ "$WARN" -gt 0 ]; then
  exit 1
fi
exit 0




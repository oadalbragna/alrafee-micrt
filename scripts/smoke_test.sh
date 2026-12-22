#!/usr/bin/env bash
# ============================================================================
# Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
# File: scripts/smoke_test.sh
# Purpose: Post-deployment read-only smoke test (GET/HEAD only, zero secrets/keys).
# Usage:
#   BASE_URL="https://alrafeerouter.zone.id" ./scripts/smoke_test.sh
#   ./scripts/smoke_test.sh "http://127.0.0.1:3000"
# ============================================================================

set -u

BASE_URL="${1:-${BASE_URL:-}}"
if [ -z "$BASE_URL" ]; then
  echo "Usage: BASE_URL=https://your-backend.example.com $0"
  exit 2
fi

# Strip trailing slash
BASE_URL="${BASE_URL%/}"

PASS_COUNT=0
FAIL_COUNT=0
CURL_TIMEOUT="${SMOKE_TIMEOUT:-15}"

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '[PASS] %s\n' "$1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '[FAIL] %s\n' "$1"
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fetch_get() {
  local path="$1"
  local out_file="$2"
  curl -sS -m "$CURL_TIMEOUT" -o "$out_file" -w "%{http_code}" "${BASE_URL}${path}" 2>/dev/null || echo "000"
}

fetch_head() {
  local path="$1"
  curl -sS -I -m "$CURL_TIMEOUT" -o /dev/null -w "%{http_code}" "${BASE_URL}${path}" 2>/dev/null || echo "000"
}

echo "=== Jalsah Backend Smoke Test (GET/HEAD only, no secrets) ==="
echo "Target: $BASE_URL"
echo ""

# 1. GET /health -> HTTP 200, status=ok, schema=ok
HEALTH_BODY="$TMP_DIR/health.json"
HEALTH_CODE="$(fetch_get "/health" "$HEALTH_BODY")"
if [ "$HEALTH_CODE" = "200" ] \
   && grep -qE '"status"[[:space:]]*:[[:space:]]*"ok"' "$HEALTH_BODY" \
   && grep -qE '"schema"[[:space:]]*:[[:space:]]*"ok"' "$HEALTH_BODY"; then
  pass "GET /health -> HTTP 200, status=ok, schema=ok"
else
  fail "GET /health -> HTTP $HEALTH_CODE (expected 200 with status=ok and schema=ok)"
fi

# 2. HEAD /health -> HTTP 200
HEAD_HEALTH_CODE="$(fetch_head "/health")"
if [ "$HEAD_HEALTH_CODE" = "200" ]; then
  pass "HEAD /health -> HTTP 200"
else
  fail "HEAD /health -> HTTP $HEAD_HEALTH_CODE (expected 200)"
fi

# 3. GET /privacy -> HTTP 200 HTML with AR/EN privacy content
PRIVACY_BODY="$TMP_DIR/privacy.html"
PRIVACY_CODE="$(fetch_get "/privacy" "$PRIVACY_BODY")"
if [ "$PRIVACY_CODE" = "200" ] \
   && grep -q "سياسة الخصوصية" "$PRIVACY_BODY" \
   && grep -q "Privacy Policy" "$PRIVACY_BODY"; then
  pass "GET /privacy -> HTTP 200 bilingual HTML"
else
  fail "GET /privacy -> HTTP $PRIVACY_CODE (missing expected HTML content)"
fi

# 4. GET /delete-account -> HTTP 200 HTML with AR/EN deletion content
DELETE_BODY="$TMP_DIR/delete.html"
DELETE_CODE="$(fetch_get "/delete-account" "$DELETE_BODY")"
if [ "$DELETE_CODE" = "200" ] \
   && grep -q "حذف الحساب" "$DELETE_BODY" \
   && grep -q "Account Deletion" "$DELETE_BODY"; then
  pass "GET /delete-account -> HTTP 200 bilingual HTML"
else
  fail "GET /delete-account -> HTTP $DELETE_CODE (missing expected HTML content)"
fi

# 5. GET /api/v1/settings/public -> HTTP 200, has update, maintenance, otpChannelMode
SETTINGS_BODY="$TMP_DIR/settings_public.json"
SETTINGS_CODE="$(fetch_get "/api/v1/settings/public" "$SETTINGS_BODY")"
if [ "$SETTINGS_CODE" = "200" ] \
   && grep -qE '"update"[[:space:]]*:' "$SETTINGS_BODY" \
   && grep -qE '"maintenance"[[:space:]]*:' "$SETTINGS_BODY" \
   && grep -qE '"otpChannelMode"[[:space:]]*:' "$SETTINGS_BODY"; then
  pass "GET /api/v1/settings/public -> HTTP 200 with update, maintenance, otpChannelMode"
else
  fail "GET /api/v1/settings/public -> HTTP $SETTINGS_CODE (missing update/maintenance/otpChannelMode)"
fi

# 6. Secret leak check on /api/v1/settings/public (must NOT expose authkey, token, secret, widgetId)
if grep -qiE '"[^"]*(authkey|auth_key|token|secret|password|widgetid|widget_id|msg91)[^"]*"[[:space:]]*:' "$SETTINGS_BODY" \
   || grep -qiE '(authkey|tokenAuth|msg91AuthKey|msg91TokenAuth|JWT_SECRET|ENCRYPTION_MASTER_KEY)' "$SETTINGS_BODY"; then
  fail "GET /api/v1/settings/public secret-leak check -> sensitive key/pattern detected!"
else
  pass "GET /api/v1/settings/public secret-leak check -> zero authkey/token/secret/widgetId patterns"
fi

# 7. Unauthenticated subscription routes check (GET only -> fail-closed 401, no leak)
SUB_PLANS_BODY="$TMP_DIR/sub_plans.json"
SUB_PLANS_CODE="$(fetch_get "/api/v1/subscription/plans" "$SUB_PLANS_BODY")"
if [ "$SUB_PLANS_CODE" = "401" ]; then
  pass "GET /api/v1/subscription/plans (no token) -> HTTP 401 fail-closed"
else
  fail "GET /api/v1/subscription/plans (no token) -> HTTP $SUB_PLANS_CODE (expected 401)"
fi

SUB_STATUS_BODY="$TMP_DIR/sub_status.json"
SUB_STATUS_CODE="$(fetch_get "/api/v1/subscription/status" "$SUB_STATUS_BODY")"
if [ "$SUB_STATUS_CODE" = "401" ]; then
  pass "GET /api/v1/subscription/status (no token) -> HTTP 401 fail-closed"
else
  fail "GET /api/v1/subscription/status (no token) -> HTTP $SUB_STATUS_CODE (expected 401)"
fi

# 8. Unauthenticated Super Admin OTP route check (must be 401)
ADMIN_POLICY_BODY="$TMP_DIR/admin_policy.json"
ADMIN_POLICY_CODE="$(fetch_get "/api/v1/admin/otp/policy" "$ADMIN_POLICY_BODY")"
if [ "$ADMIN_POLICY_CODE" = "401" ]; then
  pass "GET /api/v1/admin/otp/policy (no token) -> HTTP 401 fail-closed"
else
  fail "GET /api/v1/admin/otp/policy (no token) -> HTTP $ADMIN_POLICY_CODE (expected 401)"
fi

# 9. Removed legacy widget verification endpoint check (must be 404)
LEGACY_WIDGET_BODY="$TMP_DIR/legacy_widget.json"
LEGACY_WIDGET_CODE="$(fetch_get "/api/v1/auth/otp/verify-widget-token" "$LEGACY_WIDGET_BODY")"
if [ "$LEGACY_WIDGET_CODE" = "404" ]; then
  pass "GET /api/v1/auth/otp/verify-widget-token -> HTTP 404 (removed)"
else
  fail "GET /api/v1/auth/otp/verify-widget-token -> HTTP $LEGACY_WIDGET_CODE (expected 404)"
fi

echo ""
echo "=== Summary: PASS=$PASS_COUNT FAIL=$FAIL_COUNT ==="
if [ "$FAIL_COUNT" -gt 0 ]; then
  exit 1
fi
exit 0

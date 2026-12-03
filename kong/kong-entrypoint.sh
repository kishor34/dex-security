#!/bin/sh
set -eu

TEMPLATE_FILE="${KONG_TEMPLATE_FILE:-/etc/kong/kong.template.yml}"
RENDERED_FILE="/tmp/kong.yml"

KC_URL="${KEYCLOAK_URL:-https://dex-keycloak.colakin.com}"
KC_REALM="${KEYCLOAK_REALM:-dex-enterprise-realm}"
KC_ISSUER="${KEYCLOAK_ISSUER:-${KC_URL%/}/realms/${KC_REALM}}"
JWT_ISS="${JWT_ISSUER:-dex-security-studio}"
DEX_CORE_ISS="${DEX_CORE_JWT_ISSUER:-https://dex-api.colakin.com}"

SECRET_VAL="${SECRET_KEY:-}"
if [ -z "$SECRET_VAL" ] || [ "${#SECRET_VAL}" -lt 32 ]; then
  SECRET_VAL="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo 'dex-sec-ephemeral')-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo 'fallback-secret-key')"
fi

RUNNER_KEY="${DEX_RUNNER_API_KEY:-dex-sec-runner-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo 'key')}"
GH_SECRET="${GITHUB_WEBHOOK_SECRET:-dex-sec-gh-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo 'secret')}"

RAW_KC_PUB="${KEYCLOAK_REALM_PUBLIC_KEY:-}"
if [ -z "$RAW_KC_PUB" ] && command -v curl >/dev/null 2>&1; then
  RAW_KC_PUB="$(curl -fsS --max-time 3 "${KC_URL%/}/realms/${KC_REALM}" 2>/dev/null | sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p' || true)"
fi
if [ -z "$RAW_KC_PUB" ] && command -v resty >/dev/null 2>&1; then
  RAW_KC_PUB="$(KC_REALM_URL="${KC_URL%/}/realms/${KC_REALM}" resty -e 'local ok, http = pcall(require, "resty.http"); if not ok then return end; local c = http.new(); c:set_timeout(3000); local res = c:request_uri(os.getenv("KC_REALM_URL"), {ssl_verify=false}); if res and res.status == 200 and res.body then local k = res.body:match("\"public_key\"%s*:%s*\"([^\"]+)\""); if k then io.write(k) end end' 2>/dev/null || true)"
fi

if [ -n "$RAW_KC_PUB" ]; then
  CLEAN_B64="$(printf '%s' "$RAW_KC_PUB" | sed 's/-----BEGIN PUBLIC KEY-----//g; s/-----END PUBLIC KEY-----//g' | tr -d '\r\n ')"
else
  CLEAN_B64="MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4ejxdH4J8kpLr754cs4/Rt05QNJBRFl+UgIgMP549Yd3QZVQ6KxnOGzo/EFh0F5nsRc8CYtqIGd9qCLcKwrhzCLvTEUOY2XJtO+vS7poXoxzkJ8rOfGP57dep/C1cgjlV2hMSLI1MT/v/XPlFflIDkGyldNrwKnN4M8qgz7/juALmxJ7p/Gt+uOhZSUgcaQTgJCABn071uyeYBlFsdQj4FsAT/0n10mK6VelfbRmNG4Joi/XVC2688gmiYzUER2gkqCEeTLzb9m4JgW7KtCPLefXSSxEzTj+po/blGmC56afsQCWEvNC1+CFO7ot/s4f0fT1AWN3FeNrSy8CijILGQIDAQAB"
fi

WRAPPED_B64="$(printf '%s' "$CLEAN_B64" | fold -w 64 | sed 's/^/          /')"
PEM_BLOCK="$(printf '          -----BEGIN PUBLIC KEY-----\n%s\n          -----END PUBLIC KEY-----' "$WRAPPED_B64")"

awk -v kc_iss="$KC_ISSUER" \
    -v jwt_iss="$JWT_ISS" \
    -v core_iss="$DEX_CORE_ISS" \
    -v sec="$SECRET_VAL" \
    -v rkey="$RUNNER_KEY" \
    -v ghsec="$GH_SECRET" \
    -v pem="$PEM_BLOCK" '
function rep(str, pat, val,    idx) {
  while ((idx = index(str, pat)) > 0) {
    str = substr(str, 1, idx - 1) val substr(str, idx + length(pat))
  }
  return str
}
{
  line = $0
  if (line == "__KEYCLOAK_RSA_PUBLIC_KEY__") {
    print pem
  } else {
    line = rep(line, "__KEYCLOAK_ISSUER__", kc_iss)
    line = rep(line, "__JWT_ISSUER__", jwt_iss)
    line = rep(line, "__DEX_CORE_JWT_ISSUER__", core_iss)
    line = rep(line, "__SECRET_KEY__", sec)
    line = rep(line, "__DEX_RUNNER_API_KEY__", rkey)
    line = rep(line, "__GITHUB_WEBHOOK_SECRET__", ghsec)
    print line
  }
}' "$TEMPLATE_FILE" > "$RENDERED_FILE"

export KONG_DECLARATIVE_CONFIG="$RENDERED_FILE"
exec /docker-entrypoint.sh kong docker-start

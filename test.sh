#!/bin/bash
# Valid and invalid request examples for every Approov feature, using the test keys.
#
# Server must run with test-approov-config.json and test.env, with annotate mode OFF
# (in annotate mode failing requests are passed through with 200), e.g.:
#   cp test/testdata/test-approov-config.json /tmp/aptest/approov-config.json
#   cp test/testdata/test.env /tmp/aptest/.env
#   cd /tmp/aptest && HTTP_PORT=8088 /path/to/server
#
# Usage: ./test.sh [HS256|RS256|PS256|ES256|A256GCMKW]   (default ES256)
set -o errexit -o nounset -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
KEYS="${SCRIPT_DIR}/test-keys.json"
BASE_URL="${BASE_URL:-http://localhost:8088}"
ALG="${1:-A256GCMKW}"
KID="test-$(echo "${ALG}" | tr '[:upper:]' '[:lower:]')"

# ---------- helpers ----------
b64url() { openssl base64 -e -A | tr '+/' '-_' | tr -d '='; }
b64std() { openssl base64 -e -A; }
sha256_b64() { printf '%s' "$1" | openssl dgst -sha256 -binary | b64std; }

# keyfield <kid> <role> <field>
keyfield() { jq -r --arg kid "$1" --arg role "$2" --arg f "$3" \
  '.keys[] | select(.kid==$kid and .role==$role) | .[$f]' "${KEYS}"; }

# ES256 signature over stdin -> raw r||s (64 bytes) on stdout
es256_raw() {
  openssl dgst -sha256 -sign "$1" | openssl asn1parse -inform DER \
    | awk -F: '/INTEGER/{printf "%064s", $NF}' | tr ' ' 0 | xxd -r -p
}

# make_token <alg> <kid> <role> <payload-json> [header-kid]
# signs with the key <kid>/<role> from test-keys.json; header-kid overrides the kid put in the header
make_token() {
  local alg="$1" kid="$2" role="$3" payload="$4" hkid="${5:-$2}"
  if [[ "${alg}" == "A256GCMKW" ]]; then
    (cd "${REPO_ROOT}" && go run ./scripts/jwe "${hkid}" "$(keyfield "${kid}" "${role}" secretHex)" "${payload}")
    return
  fi
  local header body input sig
  header="$(jq -nc --arg alg "${alg}" --arg kid "${hkid}" '{alg:$alg,typ:"JWT",kid:$kid}' | b64url)"
  body="$(printf '%s' "${payload}" | b64url)"
  input="${header}.${body}"
  case "${alg}" in
    HS256) sig="$(printf '%s' "${input}" | openssl dgst -sha256 -mac HMAC \
                  -macopt hexkey:"$(keyfield "${kid}" "${role}" secretHex)" -binary | b64url)" ;;
    RS256) sig="$(printf '%s' "${input}" | openssl dgst -sha256 \
                  -sign <(keyfield "${kid}" "${role}" privatePem) | b64url)" ;;
    PS256) sig="$(printf '%s' "${input}" | openssl dgst -sha256 -sigopt rsa_padding_mode:pss \
                  -sigopt rsa_pss_saltlen:32 -sign <(keyfield "${kid}" "${role}" privatePem) | b64url)" ;;
    ES256) sig="$(printf '%s' "${input}" | es256_raw <(keyfield "${kid}" "${role}" privatePem) | b64url)" ;;
    *) echo "unsupported alg ${alg}" >&2; return 1 ;;
  esac
  printf '%s.%s' "${input}" "${sig}"
}

# payload [extra-claims-json] [exp-offset-seconds]: valid for 5 minutes by default
payload() {
  local extra="${1:-}" offset="${2:-300}"
  [[ -z "${extra}" ]] && extra='{}'
  jq -nc --argjson exp $(( $(date +%s) + offset )) --argjson extra "${extra}" '{exp:$exp} + $extra'
}

# valid_token [extra-claims-json]
valid_token() { make_token "${ALG}" "${KID}" valid "$(payload "${1:-}")"; }
# token signed with a key that is not in the config (same kid)
wrong_token() { make_token "${ALG}" "${KID}" wrong "$(payload "${1:-}")"; }

# HTTP message signature base, as built by BuildSignatureRecept
# sig_base <signature-params> [<component-line>...]   e.g. '"@method": GET'
sig_base() {
  local params="$1"; shift
  local line
  for line in "$@"; do printf '%s\n' "${line}"; done
  printf '"@signature-params": %s' "${params}"
}

# sig_params <components> <alg> [created-offset] [expires-offset]
sig_params() {
  local now; now="$(date +%s)"
  printf '(%s);created=%s;expires=%s;alg="%s"' "$1" $(( now + ${3:-0} )) $(( now + ${4:-60} )) "$2"
}

# install (device) signature over stdin -> base64std
install_sign() { es256_raw <(keyfield device-es256 device privatePem) | b64std; }

# account signature over stdin -> base64std; key = HMAC-SHA512(account secret, did bytes)
MSKID="$(jq -r .accountMessageSigning.mskid "${KEYS}")"
DID="$(jq -r .accountMessageSigning.did "${KEYS}")"
SECRET_HEX="$(jq -r .accountMessageSigning.secretB64 "${KEYS}" | openssl base64 -d -A | xxd -p | tr -d '\n')"
ACCOUNT_KEY_HEX="$(printf '%s' "${DID}" | openssl base64 -d -A \
  | openssl dgst -sha512 -mac HMAC -macopt hexkey:"${SECRET_HEX}" -binary | xxd -p | tr -d '\n')"
account_sign() { openssl dgst -sha256 -mac HMAC -macopt hexkey:"${ACCOUNT_KEY_HEX}" -binary | b64std; }

FAILS=0
check() { # check <name> <expected> <curl args...>
  local name="$1" expected="$2"; shift 2
  local code; code="$(curl -s -o /dev/null -w '%{http_code}' "$@")"
  if [[ "${code}" == "${expected}" ]]; then
    printf '\033[0;32mPASS\033[0m %-58s %s\n' "${name}" "${code}"
  else
    printf '\033[0;31mFAIL\033[0m %-58s got %s, want %s\n' "${name}" "${code}" "${expected}"
    FAILS=$((FAILS + 1))
  fi
}

echo "Algorithm: ${ALG} (kid=${KID}), server: ${BASE_URL}"

# ---------- 1. Token check ----------
uri="${BASE_URL}/token-check"
check "Token check - valid token" 200 -H "Approov-Token: $(valid_token)" "${uri}"
check "Token check - invalid token" 401 -H "Approov-Token: $(wrong_token)" "${uri}"
check "Token check - expired token" 401 \
  -H "Approov-Token: $(make_token "${ALG}" "${KID}" valid "$(payload '' -60)")" "${uri}"
check "Token check - missing token" 401 "${uri}"
check "Token check - unknown kid" 401 \
  -H "Approov-Token: $(make_token "${ALG}" "${KID}" valid "$(payload)" unknown-kid)" "${uri}"
# header says HS256 but the kid belongs to the ES256 key
check "Token check - kid/alg mismatch" 401 \
  -H "Approov-Token: $(make_token HS256 test-hs256 valid "$(payload)" test-es256)" "${uri}"
none_token="$(jq -nc --arg kid "${KID}" '{alg:"none",typ:"JWT",kid:$kid}' | b64url).$(payload | b64url)."
check "Token check - alg: none" 401 -H "Approov-Token: ${none_token}" "${uri}"

# ---------- 2. Single binding (Authorization) ----------
# pay = base64std(sha256(<Authorization value>))
uri="${BASE_URL}/token-binding"
auth="Bearer test-user-token"
pay="$(jq -nc --arg p "$(sha256_b64 "${auth}")" '{pay:$p}')"
check "Single Binding - valid token and header" 200 \
  -H "Approov-Token: $(valid_token "${pay}")" -H "Authorization: ${auth}" "${uri}"
check "Single Binding - missing Authorization header" 401 \
  -H "Approov-Token: $(valid_token "${pay}")" "${uri}"
check "Single Binding - incorrect Authorization header" 401 \
  -H "Approov-Token: $(valid_token "${pay}")" -H "Authorization: Bearer other-user-token" "${uri}"
check "Single Binding - invalid token" 401 \
  -H "Approov-Token: $(wrong_token "${pay}")" -H "Authorization: ${auth}" "${uri}"

# ---------- 3. Double binding (Authorization + SessionId) ----------
# pay = base64std(sha256(<Authorization><SessionId>)) - values concatenated in policy order
uri="${BASE_URL}/token-double-binding"
session="session-12345"
pay="$(jq -nc --arg p "$(sha256_b64 "${auth}${session}")" '{pay:$p}')"
check "Double Binding - valid token and headers" 200 -H "Approov-Token: $(valid_token "${pay}")" \
  -H "Authorization: ${auth}" -H "SessionId: ${session}" "${uri}"
check "Double Binding - missing binding headers" 401 -H "Approov-Token: $(valid_token "${pay}")" \
  -H "Authorization: ${auth}" "${uri}"
check "Double Binding - incorrect binding headers" 401 -H "Approov-Token: $(valid_token "${pay}")" \
  -H "Authorization: ${auth}" -H "SessionId: session-99999" "${uri}"
check "Double Binding - invalid token" 401 -H "Approov-Token: $(wrong_token "${pay}")" \
  -H "Authorization: ${auth}" -H "SessionId: ${session}" "${uri}"

# ---------- 4. Content digest ----------
# Content-Digest: sha-256=:<base64std(sha256(body))>:
uri="${BASE_URL}/content-digest"
body='{"hello":"world"}'
token="$(valid_token)"
check "Content Digest - correct" 200 -X POST -H "Approov-Token: ${token}" \
  -H "Content-Type: application/json" -H "Content-Digest: sha-256=:$(sha256_b64 "${body}"):" \
  --data-binary "${body}" "${uri}"
check "Content Digest - invalid content-digest" 401 -X POST -H "Approov-Token: ${token}" \
  -H "Content-Type: application/json" -H "Content-Digest: sha-256=:$(sha256_b64 '{"hello":"other"}'):" \
  --data-binary "${body}" "${uri}"
check "Content Digest - missing content-digest" 401 -X POST -H "Approov-Token: ${token}" \
  -H "Content-Type: application/json" --data-binary "${body}" "${uri}"

# ---------- 5. Install message signing ----------
# token carries ipk (device public key, base64 DER); request is signed with device private key
uri="${BASE_URL}/message-signing"
ipk="$(keyfield device-es256 device publicDerB64)"
token="$(valid_token "$(jq -nc --arg ipk "${ipk}" '{ipk:$ipk}')")"
alg="ecdsa-p256-sha256"

params="$(sig_params '"@method"' "${alg}")"
sig="$(sig_base "${params}" '"@method": GET' | install_sign)"
check "Message Signing - minimal components valid" 200 -H "Approov-Token: ${token}" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" "${uri}"

params="$(sig_params '"@method" "@target-uri"' "${alg}")"
sig="$(sig_base "${params}" '"@method": GET' "\"@target-uri\": ${uri}" | install_sign)"
check "Message Signing - valid request with target-uri" 200 -H "Approov-Token: ${token}" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" "${uri}"

# signature covers content-digest of the original body, request carries a different body + digest
params="$(sig_params '"@method" "content-digest"' "${alg}")"
sig="$(sig_base "${params}" '"@method": POST' "\"content-digest\": sha-256=:$(sha256_b64 "${body}"):" | install_sign)"
check "Message Signing - tampered payload" 401 -X POST -H "Approov-Token: ${token}" \
  -H "Content-Digest: sha-256=:$(sha256_b64 '{"hello":"tampered"}'):" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" \
  --data-binary '{"hello":"tampered"}' "${uri}"

params="$(sig_params '"@method"' "${alg}")"
sig="$(sig_base "${params}" '"@method": DELETE' | install_sign)"
check "Message Signing - tampered signature" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" "${uri}"

sig="$(sig_base "${params}" '"@method": GET' | install_sign)"
check "Message Signing - missing signature header" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: install=${params}" "${uri}"
check "Message Signing - label mismatch" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: other=${params}" -H "Signature: other=:${sig}:" "${uri}"
check "Message Signing - missing token IPK" 401 -H "Approov-Token: $(valid_token)" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" "${uri}"

params="$(sig_params '"@method"' "rsa-pss-sha512")"
sig="$(sig_base "${params}" '"@method": GET' | install_sign)"
check "Message Signing - unsupported algorithm" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" "${uri}"

params="$(sig_params '"@method"' "${alg}" -120 -60)"
sig="$(sig_base "${params}" '"@method": GET' | install_sign)"
check "Message Signing - expired timestamp" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" "${uri}"

params="$(sig_params '"@method"' "${alg}" 60 120)"
sig="$(sig_base "${params}" '"@method": GET' | install_sign)"
check "Message Signing - future signature" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: install=${params}" -H "Signature: install=:${sig}:" "${uri}"

# ---------- 6. Account message signing ----------
# token carries mskid + did; key = HMAC-SHA512(account secret, did bytes); sig = HMAC-SHA256(key, base)
uri="${BASE_URL}/account-message-signing"
ms_claims() { jq -nc --arg m "$1" --arg d "$2" '{mskid:$m,did:$d}'; }
token="$(valid_token "$(ms_claims "${MSKID}" "${DID}")")"
alg="hmac-sha256"

params="$(sig_params '"@method"' "${alg}")"
sig="$(sig_base "${params}" '"@method": GET' | account_sign)"
check "Account Message Signing - minimal components valid" 200 -H "Approov-Token: ${token}" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${sig}:" "${uri}"

params="$(sig_params '"@method" "@target-uri"' "${alg}")"
sig="$(sig_base "${params}" '"@method": GET' "\"@target-uri\": ${uri}" | account_sign)"
check "Account Message Signing - valid request with target-uri" 200 -H "Approov-Token: ${token}" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${sig}:" "${uri}"

params="$(sig_params '"@method"' "${alg}")"
sig="$(sig_base "${params}" '"@method": GET' | account_sign)"
check "Account Message Signing - tampered mskid" 401 \
  -H "Approov-Token: $(valid_token "$(ms_claims "tampered-mskid" "${DID}")")" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${sig}:" "${uri}"
check "Account Message Signing - tampered did" 401 \
  -H "Approov-Token: $(valid_token "$(ms_claims "${MSKID}" "$(printf 'tampered-device' | b64std)")")" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${sig}:" "${uri}"

bad_sig="$(sig_base "${params}" '"@method": DELETE' | account_sign)"
check "Account Message Signing - tampered signature" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${bad_sig}:" "${uri}"
check "Account Message Signing - missing signature header" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: account=${params}" "${uri}"
check "Account Message Signing - label mismatch" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: other=${params}" -H "Signature: other=:${sig}:" "${uri}"

params="$(sig_params '"@method"' "hmac-sha512")"
sig="$(sig_base "${params}" '"@method": GET' | account_sign)"
check "Account Message Signing - unsupported algorithm" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${sig}:" "${uri}"

params="$(sig_params '"@method"' "${alg}" -120 -60)"
sig="$(sig_base "${params}" '"@method": GET' | account_sign)"
check "Account Message Signing - expired timestamp" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${sig}:" "${uri}"

params="$(sig_params '"@method"' "${alg}" 60 120)"
sig="$(sig_base "${params}" '"@method": GET' | account_sign)"
check "Account Message Signing - future signature" 401 -H "Approov-Token: ${token}" \
  -H "Signature-Input: account=${params}" -H "Signature: account=:${sig}:" "${uri}"

echo
[[ "${FAILS}" -eq 0 ]] && echo "All passed" || { echo "${FAILS} failed"; exit 1; }

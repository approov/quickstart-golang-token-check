#!/bin/bash
set -o errexit
set -o nounset
set -o pipefail

#######################################
# Approov demo API test harness.
#
# Description:
#   Calls unprotected and protected endpoints of the Approov demo API,
#   validates HTTP status codes and logs complete HTTP exchanges
#   (request + response) to a timestamped log file.
#
# Dependencies:
#   - bash
#   - curl
#   - approov CLI available on PATH and configured
#
# Environment:
#   BASE_URL:
#     Base URL of the API under test. Default: http://localhost:8088
#   TOKDIR:
#     Directory where temporary token files are stored. Default: .config
#     LOGDIR=${TOKDIR}/logs, LOGFILE=${ALG_USED}{LOGDIR}/<timestamp>.log
#######################################

# Constants
ALG_USED=""
readonly BASE_URL="${BASE_URL:-http://localhost:8088}"
readonly TOKDIR="${TOKDIR:-.config}"
readonly LOGDIR="${TOKDIR}/logs"
LOGFILE="${LOGDIR}/${ALG_USED}$(date '+%Y-%m-%d_%H-%M-%S').log"
readonly CONTAINER_NAME="${CONTAINER_NAME:-approov-quickstart-go-app}"
# Globals
# is_approov_disabled:
#   Boolean flag indicating if Approov checks appear disabled
#   based on /approov-state endpoint.
is_approov_disabled=false
success_code=200
failure_code=401

# state_http_code:
#   HTTP status code from /approov-state endpoint.
state_http_code=''

#######################################
# Print error message to STDERR with timestamp.
# Globals:
#   None
# Arguments:
#   All arguments are printed as the error message.
# Outputs:
#   Writes formatted error message to STDERR.
# Returns:
#   0
#######################################
err() {
	echo "[$(date +'%Y-%m-%dT%H:%M:%S%z')]: $*" >&2
}

#######################################
# Ensure a required command exists on PATH.
# Globals:
#   None
# Arguments:
#   command name to check.
# Outputs:
#   Error message to STDERR if command is missing.
# Returns:
#   Exits the script with code 1 if the command is missing.
#######################################
requirement_check() {
	local cmd="$1"

	if ! command -v "${cmd}" >/dev/null 2>&1; then
		err "Missing required command: ${cmd}"
		exit 1
	fi
}

#######################################
# Generate an Approov token into an output file.
# Globals:
#   None
# Arguments:
#   output file path.
#   arguments passed to "approov token".
# Outputs:
#   Captures stdout+stderr from "approov token", takes the last non-empty
#   line as the token, and writes only that line to the output file.
# Returns:
#   0 on success.
#   1 on failure (CLI error or no token produced).
#######################################
gen_token() {
	local outfile="$1"
	shift

	set +o errexit
	local cli_output
	cli_output="$(approov token "$@" 2>&1)"
	local rc=$?
	set -o errexit

	if ((rc != 0)); then
		err "Approov CLI failed: approov token $*"
		printf '%s\n' "${cli_output}" >&2
		return 1
	fi

	# Prints notices before the token, grab the last non-empty line.
	local token
	token="$(printf '%s\n' "${cli_output}" | awk 'NF{last=$0} END{print last}')"
	if [[ -z "${token}" ]]; then
		err "Approov CLI produced no token output"
		return 1
	fi

	printf '%s\n' "${token}" >"${outfile}"
}

#######################################
# Print test result and append full HTTP exchange to a log file.
# Globals:
#   LOGFILE
#   is_approov_disabled
# Arguments:
#   $1 - test name.
#   $2 - expected HTTP status code.
#   $3 - actual HTTP status code.
#   $4 - full HTTP response (headers + body).
# Outputs:
#   Human-readable result to STDOUT.
#   Detailed log entry appended to LOGFILE.
# Returns:
#   0
#######################################
print_test_result() {
	local name="$1"
	local expected="$2"
	local status="$3"
	local resp="$4"

    local result=$'\033[0;31mFailed\033[0m'
    if [[ "${status}" == "${expected}" ]]; then
    	result=$'\033[0;32mPassed\033[0m'
    fi

    echo "${name}: ${result}  (status: ${status}, expected: ${expected})"


	{
		echo "Test: ${name}"
		echo "Expected status: ${expected}"
		echo "Actual status:   ${status}"
		if [[ "${is_approov_disabled}" == "false" ]]; then
			echo "Approov State: enabled, token checks performed."
		else
			echo "Approov State: disabled, no checks performed."
		fi
		echo
		echo "HTTP exchange:"
		echo "${resp}"
		echo
	} >>"${LOGFILE}" 2>&1
}

#######################################
# Execute a curl call for a test and evaluate the result.
# Globals:
#   None
# Notes:
#   Uses print_test_result, which logs to LOGFILE and reads
#   is_approov_disabled.
# Arguments:
#   test name.
#   expected HTTP status code.
#   arguments passed to curl.
# Outputs:
#   Short result to STDOUT, full HTTP exchange appended to LOGFILE.
# Returns:
#   0 on success, curl's exit code on failure.
#######################################




run_test() {
	# shift after each grab so $1 advances (name -> expected -> rest)
	local name="$1"; shift
	local expected="$1"; shift

	local resp
	local status
	local curl_rc

	# -i: include headers, -s: silent
	set +o errexit
	resp="$(curl -i -s "$@")"
	curl_rc=$?
	set -o errexit

	if ((curl_rc != 0)); then
		err "curl failed for ${name} (rc=${curl_rc})"
		return "${curl_rc}"
	fi

	status="$(
		printf '%s\n' "${resp}" |
			grep -m1 '^HTTP/' |
			awk '{print $2}'
	)"

	print_test_result "${name}" "${expected}" "${status}" "${resp}"
}

b64url_encode() {
  openssl base64 -e -A | tr '+/' '-_' | tr -d '='
}

b64url_decode() {
  local input="$1"
  local pad=$(( (4 - ${#input} % 4) % 4 ))
  printf '%s%.*s' "$input" "$pad" "====" | tr '_-' '/+' | openssl base64 -d -A
}


setup () {
    while true; do
      echo "approov-package testing"
      echo "1. basic test (approov-token, token-binding, token-double-binding, content-digest, message-signing)"
      echo "2. main algorithms test (HS256, RS256, ES256, A256GCMKW)"
      echo "3. all algorithms test (HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512)"
      echo "4. exit"

      read -p "select an option: " option
      case $option in
        1)
          echo "running basic test..."
          pre_package_test "default"
          ;;
        2)
          echo "running main algorithms test..."
          pre_package_test "main_algorithms"
          ;;
        3)
          echo "running all algorithms test..."
          pre_package_test "all_algorithms"
          ;;
        4)
          echo "exiting..."
          exit 0
          ;;
        *)
          echo "invalid option. please try again."
          ;;
      esac
    done

}

main() {
	requirement_check "approov"
	requirement_check "curl"
	AllowedAlgorhitms=("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")

	mkdir -p "${TOKDIR}" "${LOGDIR}"

	echo "Listing Approov API configuration:"
	approov api -list
	echo

	echo "Approov state check:"
	local state_response
	state_response="$(curl -i -s "${BASE_URL}/approov-state")"
	state_http_code="$(
		printf '%s\n' "${state_response}" |
			grep -m1 '^HTTP/' |
			awk '{print $2}'
	)"

	if [[ "${state_http_code}" != "200" || -z "${state_http_code}" ]]; then
		err "Failed to get Approov state from ${BASE_URL}/approov-state (status=${state_http_code:-unknown})"
		exit 1
	fi

	if grep -q '"approovEnabled":true' <<<"${state_response}"; then
		echo " Approov service: ENABLED"
		is_approov_disabled=false
	else
		echo " Approov service: DISABLED"
		is_approov_disabled=true
		failure_code=200
	fi
	echo

    setup
	# package_test "default"
}

pre_package_test() {

    setup_name="$1"
    echo "TESTING ${setup_name} SETUP"
    rr="$(approov keyset -list | awk '{print $1}')"
    count_of_keysets="$(echo "$rr" | head -n 1)"
    if [[ "$setup_name" == "default" ]]; then
        ALG_USED=""
        LOGFILE="${LOGDIR}/${ALG_USED}$(date '+%Y-%m-%d_%H-%M-%S').log"
        package_test
    elif [[ "$count_of_keysets" == "10" ]]; then
        echo "you have reached the limit of keysets. please remove some keysets before running the test."
        exit 1
    elif [[ "$setup_name" == "main_algorithms" ]]; then
        AllowedAlgorhitms=("HS256" "RS256" "ES256" "A256GCMKW")
        # AllowedAlgorhitms=("HS256")
        for alg in "${AllowedAlgorhitms[@]}"; do
        	echo "algorithm: $alg"
        	ALG_USED="${alg}_"
            LOGFILE="${LOGDIR}/${ALG_USED}$(date '+%Y-%m-%d_%H-%M-%S').log"
        	approov keyset -add "$alg"
        	current="$(approov keyset -list | awk '{print $1}' | tail -n 1)"
            echo "Added keyset with KID: $current for algorithm: $alg to example.com"
        	approov api -add example.com -keySetKID "$current"

        	restart_server
        	package_test \
                ${current} \
                ${alg}

            echo "Removing example.com with KID: $current for algorithm: $alg"
        	approov api -remove example.com
            echo "Removing keyset with KID: $current for algorithm: $alg from example.com"
        	approov keyset -remove -kid "$current"
        done
    approov api -add example.com
    restart_server
    elif [[ "$setup_name" == "all_algorithms" ]]; then
        AllowedAlgorhitms=("HS256" "HS384" "HS512" "RS256" "RS384" "RS512" "PS256" "PS384" "PS512" "ES256" "ES384" "ES512" "A256GCMKW")
        for alg in "${AllowedAlgorhitms[@]}"; do
        	echo "algorithm: $alg"
        	ALG_USED="${alg}_"
            LOGFILE="${LOGDIR}/${ALG_USED}$(date '+%Y-%m-%d_%H-%M-%S').log"
        	approov keyset -add "$alg"
        	current="$(approov keyset -list | awk '{print $1}' | tail -n 1)"
            echo "Added keyset with KID: $current for algorithm: $alg to example.com"
        	approov api -add example.com -keySetKID "$current"

        	restart_server
        	package_test \
                ${current} \
                ${alg}


            echo "Removing example.com with KID: $current for algorithm: $alg"
        	approov api -remove example.com
            echo "Removing keyset with KID: $current for algorithm: $alg from example.com"
        	approov keyset -remove -kid "$current"
        done
    approov api -add example.com
    restart_server
    fi
}



restart_server() {
	approov secret -getBackendConfig approov-config.json

	docker cp approov-config.json "${CONTAINER_NAME}:/app/approov-config.json"
	docker restart "${CONTAINER_NAME}" >/dev/null

	local elapsed=0
	until curl -fsS "${BASE_URL}/approov-state" >/dev/null 2>&1; do
		sleep 1
		elapsed=$((elapsed + 1))
		if (( elapsed >= 60 )); then
			err "Server did not restart within 60s"
			exit 1
		fi
	done
	echo "Server restarted with new config"
}

base64url() {
  base64 | tr '+/' '-_' | tr -d '=\n'
}

#######################################
# Account Message Signing helpers.
#######################################
# acc_token <alg> <kid> <pass key hex> <mskid> <did>: prints an Approov token
# signed (HS256/HS384/HS512) or encrypted (A256GCMKW) with the key from approov-config.json.
acc_token() {
  local alg="$1" kid="$2" key_hex="$3" mskid="$4" did="$5"
  local payload unsigned sig
  payload="$(jq -ncj --arg mskid "$mskid" --arg did "$did" \
    '{aud:"", exp:1999999999, ip:"1.2.3.4", did:$did, mskid:$mskid}')"

  if [[ "$alg" == "A256GCMKW" ]]; then
    go run ./scripts/jwe "$kid" "$key_hex" "$payload"
    return
  fi

  unsigned="$(jq -ncj --arg alg "$alg" --arg kid "$kid" '{alg:$alg, typ:"JWT", kid:$kid}' | base64url)"
  unsigned+=".$(printf '%s' "$payload" | base64url)"
  sig="$(printf '%s' "$unsigned" | openssl dgst -"sha${alg#HS}" -mac HMAC -macopt hexkey:"$key_hex" -binary | base64url)"
  printf '%s.%s' "$unsigned" "$sig"
}

# acc_base <token> <signature params> [target-uri]: prints the signature base for a GET request.
acc_base() {
  printf '"@method": GET\n'
  if [[ -n "${3:-}" ]]; then
    printf '"@target-uri": %s\n' "$3"
  fi
  printf '"approov-token": %s\n"@signature-params": %s' "$1" "$2"
}

# acc_sig <device key hex> <signature base>: prints base64 HMAC-SHA256.
acc_sig() {
  printf '%s' "$2" | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$1" -binary | openssl base64 -A
}

# acc_test <name> <expected> <token> <signature-input> [signature]
acc_test() {
  local args=(-H "Approov-Token: $3" -H "Signature-Input: $4")
  if [[ -n "${5:-}" ]]; then
    args+=(-H "Signature: $5")
  fi
  run_test "$1" "$2" "${args[@]}" "${BASE_URL}/account-message-signing"
}

package_test() {

    local keyset="${1:-default_keyset}"
    local alg="${2:-default_alg}"


    approov secret -getBackendConfig approov-config.json
	# 0) Unprotected endpoint.
	run_test \
		"Unprotected request - no approov protection" \
		"${success_code}" \
		"${BASE_URL}/unprotected"

	# 1) Token check.
	gen_token \
		"${TOKDIR}/approov_token_valid" \
		-genExample \
		example.com

	# 1.1) Valid Token.
	run_test \
		"Token check - valid token" \
		"${success_code}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_valid")" \
		"${BASE_URL}/token-check"

	# 1.2) Invalid Token.
	gen_token \
		"${TOKDIR}/approov_token_invalid" \
		-genExample \
		example.com \
		-type invalid || true

	run_test \
		"Token check - invalid token" \
		"${failure_code}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_invalid")" \
		"${BASE_URL}/token-check"

	# 2) Token Binding ["Authorization"].
	local AUTH_VAL="ExampleAuthToken=="
	export HASH_INPUT="${AUTH_VAL}"

	gen_token \
		"${TOKDIR}/approov_token_bind_auth_valid" \
		-setDataHashInToken "${HASH_INPUT}" \
		-genExample \
		example.com

	# 2.1) Valid Token.
	run_test \
		"Single Binding - valid token and header" \
		"${success_code}" \
		-H "Authorization: ${AUTH_VAL}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_valid")" \
		"${BASE_URL}/token-binding"

	# 2.2) Missing Header.
	run_test \
		"Single Binding - missing Authorization header" \
		"${failure_code}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_valid")" \
		"${BASE_URL}/token-binding"

	# 2.3) Incorrect Header.
	run_test \
		"Single Binding - incorrect Authorization header" \
		"${failure_code}" \
		-H "Authorization: BadAuthToken==" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_valid")" \
		"${BASE_URL}/token-binding"

	# 2.4) Invalid Token.
	gen_token \
		"${TOKDIR}/approov_token_bind_auth_invalid" \
		-setDataHashInToken "${HASH_INPUT}" \
		-genExample \
		example.com \
		-type invalid || true

	run_test \
		"Single Binding - invalid token" \
		"${failure_code}" \
		-H "Authorization: ${AUTH_VAL}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_invalid")" \
		"${BASE_URL}/token-binding"

	# 3) Token Binding ["Authorization", "SessionId"].
	local AUTH_VAL2="ExampleAuthToken=="
	local SI_VAL="123"
	export HASH_INPUT="${AUTH_VAL2}${SI_VAL}"

	gen_token \
		"${TOKDIR}/approov_token_bind_auth_si_valid" \
		-setDataHashInToken "${HASH_INPUT}" \
		-genExample \
		example.com

	# 3.1) Valid.
	run_test \
		"Double Binding - valid token and headers" \
		"${success_code}" \
		-H "Authorization: ${AUTH_VAL2}" \
		-H "SessionId: ${SI_VAL}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_si_valid")" \
		"${BASE_URL}/token-double-binding"

	# 3.2) Missing headers.
	run_test \
		"Double Binding - missing binding headers" \
		"${failure_code}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_si_valid")" \
		"${BASE_URL}/token-double-binding"

	# 3.3) Incorrect headers.
	run_test \
		"Double Binding - incorrect binding headers" \
		"${failure_code}" \
		-H "Authorization: BadAuthToken==" \
		-H "SessionId: Bad123" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_si_valid")" \
		"${BASE_URL}/token-double-binding"

	# 3.4) Invalid token.
	gen_token \
		"${TOKDIR}/approov_token_bind_auth_si_invalid" \
		-setDataHashInToken "${HASH_INPUT}" \
		-genExample \
		example.com \
		-type invalid || true

	run_test \
		"Double Binding - invalid token" \
		"${failure_code}" \
		-H "Authorization: ${AUTH_VAL2}" \
		-H "SessionId: ${SI_VAL}" \
		-H "approov-token: $(<"${TOKDIR}/approov_token_bind_auth_si_invalid")" \
		"${BASE_URL}/token-double-binding"

    # 4 Content Digest

    # correct content-digest
    local CONTENT='{"key": "value", "id": 123}'
    local RAW_CONTENT_DIGEST
    RAW_CONTENT_DIGEST="$(printf '%s' "${CONTENT}" | openssl dgst -sha256 -binary | openssl base64 -A)"
    local CONTENT_DIGEST="sha-256=:${RAW_CONTENT_DIGEST}:"

    # correct content digest
    run_test \
        "Content Digest - correct" \
        "${success_code}" \
        -H "Content-Type: application/json" \
        -H "approov-token: $(<"${TOKDIR}/approov_token_valid")" \
        -H "Content-Digest: ${CONTENT_DIGEST}" \
        -d "${CONTENT}" \
        "${BASE_URL}/content-digest"


    # invalid content digest
    local INVALID_CONTENT_DIGEST="sha-256=:invalidcontentdigestvalue:"
    run_test \
        "Content Digest - invalid content-digest" \
        "${failure_code}" \
        -H "Content-Type: application/json" \
        -H "approov-token: $(<"${TOKDIR}/approov_token_valid")" \
        -H "Content-Digest: ${INVALID_CONTENT_DIGEST}" \
        -d "${CONTENT}" \
        "${BASE_URL}/content-digest"

    #missig content digest
    run_test \
        "Content Digest - missing content-digest" \
        "${failure_code}" \
        -H "Content-Type: application/json" \
        -H "approov-token: $(<"${TOKDIR}/approov_token_valid")" \
        -d "${CONTENT}" \
        "${BASE_URL}/content-digest"


    # 5 Message Signing
    # Generate Key Pair
    openssl ecparam -name prime256v1 -genkey -noout -out "${TOKDIR}/private_key.pem"
    openssl ec -in "${TOKDIR}/private_key.pem" -pubout -out "${TOKDIR}/public_key.pem"

    # Generate the Approov token with IPK (In-App Public Key)
    gen_token \
        "${TOKDIR}/approov_token_msg_signing_valid" \
        -setIPK "${TOKDIR}/public_key.pem" \
        -genExample \
        example.com

    # Set up timestamps and build the canonical signature base string
    local CREATED="1744292750"
    local EXPIRES="1999999999"
    local TOKEN_VAL
    TOKEN_VAL="$(<"${TOKDIR}/approov_token_msg_signing_valid")"

    # valid GET request with @method
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - minimal components valid" \
        "${success_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"


    # valid GET request with @method @traget-uri @approov-token
    local SIG_PARAMS='("@method" "@target-uri" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"@target-uri\": ${BASE_URL}/message-signing
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    # Sign, convert the DER signature to raw r||s (64 bytes), Base64-encode
    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"


    run_test \
        "Message Signing - valid request with target-uri" \
        "${success_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"

    #invalid signature (tampered payload)
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}Y
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - tampered payload" \
        "${failure_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"

    #invalid signature (tampered)
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}1:"

    run_test \
        "Message Signing - tampered signature" \
        "${failure_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"


    #missing signature header
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
    \"approov-token\": ${TOKEN_VAL}
    \"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - missing signature header" \
        "${failure_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"

    #label missmatch
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="sig1=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - label missmatch" \
        "${failure_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"

    #missing token IPK
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - missing token IPK" \
        "${failure_code}" \
        -H "approov-token: $(<"${TOKDIR}/approov_token_valid")" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"

    #unsupported algorithm
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p384-sha384";created='"${CREATED}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - unsupported alghorithm" \
        "${failure_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"

    # Expired signature timestamp
    local EXPIRES_exp="1744292751"
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED}"';expires='"${EXPIRES_exp}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - expired timestamp" \
        "${failure_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"



    # future signature
    local CREATED_future="1999999999"
    local SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created='"${CREATED_future}"';expires='"${EXPIRES}"

    local SIG_BASE
    SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN_VAL}
\"@signature-params\": ${SIG_PARAMS}"

    local RAW_SIG
    RAW_SIG="$(printf '%s' "${SIG_BASE}" \
        | openssl dgst -sha256 -sign "${TOKDIR}/private_key.pem" \
        | openssl asn1parse -inform DER \
        | awk -F: '/INTEGER/ { h = $NF; while (length(h) < 64) h = "0" h; printf "%s", substr(h, length(h) - 63) }' \
        | xxd -r -p \
        | openssl base64 -A)"

    local SIGNATURE_INPUT="install=${SIG_PARAMS}"
    local SIG_VAL="install=:${RAW_SIG}:"

    run_test \
        "Message Signing - future signature" \
        "${failure_code}" \
        -H "approov-token: ${TOKEN_VAL}" \
        -H "Signature: ${SIG_VAL}" \
        -H "Signature-Input: ${SIGNATURE_INPUT}" \
        "${BASE_URL}/message-signing"

    #6 Account Message Signing (symmetric keysets only: HS256, HS384, HS512, A256GCMKW)
    kid=$(jq -r '."apis"."example.com"."kid"' approov-config.json)
    local skip_reason=""
    if [[ $kid == "" ]]; then
        skip_reason="you can test account signing only with differnt key sets, please select option number 2 or 3 in the main menu to add a key set and run the test."
    elif [[ $alg != "HS256" && $alg != "HS384" && $alg != "HS512" && $alg != "A256GCMKW" ]]; then
        skip_reason="${alg} is not supported, approov-config.json has only the public key for RS/PS/ES keysets, so the token can't be signed (supported: HS256 HS384 HS512 A256GCMKW)"
    elif [[ $alg == "A256GCMKW" ]] && ! command -v go >/dev/null 2>&1; then
        skip_reason="A256GCMKW needs Go installed to encrypt the token (scripts/jwe)"
    fi
    if [[ -n $skip_reason ]]; then
        echo "Account Message Signing - skipped: ${skip_reason}"
       	echo
        echo "Full request and response details are saved in:"
        echo "  ${LOGFILE}"
        return 0
    fi

    local raw_secret secret_hex mskid did pass_hex k_hex
    raw_secret=$(approov secret -messageSigningKey get-base64 | tail -n 1)
    secret_hex=$(b64url_decode "$raw_secret" | xxd -p | tr -d '\n')
    mskid=$(approov secret -messageSigningKey get-raw | awk '{print $3}')
    did="ExampleApproovTokenDID=="
    pass_hex=$(b64url_decode "$(jq -r --arg id "$keyset" '[.passJWKS.keys[] | select(.kid == $id)][0].k' approov-config.json)" \
        | xxd -p | tr -d '\n')
    # per-device key: HMAC-SHA512(account secret, did)
    k_hex=$(b64url_decode "$did" \
        | openssl dgst -sha512 -mac HMAC -macopt hexkey:"$secret_hex" -binary \
        | xxd -p | tr -d '\n')

    local CREATED="1744292750"
    local EXPIRES="1999999999"
    local TOKEN_VAL SIG_PARAMS RAW_SIG
    TOKEN_VAL="$(acc_token "$alg" "$kid" "$pass_hex" "$mskid" "$did")"

    # valid GET request with @method
    SIG_PARAMS='("@method" "approov-token");alg="hmac-sha256";created='"${CREATED}"';expires='"${EXPIRES}"
    RAW_SIG="$(acc_sig "$k_hex" "$(acc_base "$TOKEN_VAL" "$SIG_PARAMS")")"
    acc_test "Account Message Signing - minimal components valid" "${success_code}" \
        "$TOKEN_VAL" "account=${SIG_PARAMS}" "account=:${RAW_SIG}:"

    # valid GET request with @method @target-uri approov-token
    local URI_PARAMS='("@method" "@target-uri" "approov-token");alg="hmac-sha256";created='"${CREATED}"';expires='"${EXPIRES}"
    local URI_SIG
    URI_SIG="$(acc_sig "$k_hex" "$(acc_base "$TOKEN_VAL" "$URI_PARAMS" "${BASE_URL}/account-message-signing")")"
    acc_test "Account Message Signing - valid request with target-uri" "${success_code}" \
        "$TOKEN_VAL" "account=${URI_PARAMS}" "account=:${URI_SIG}:"

    # tampered mskid: token claims a key id that is not the account's
    local BAD_TOKEN BAD_SIG
    BAD_TOKEN="$(acc_token "$alg" "$kid" "$pass_hex" "tampered" "$did")"
    BAD_SIG="$(acc_sig "$k_hex" "$(acc_base "$BAD_TOKEN" "$SIG_PARAMS")")"
    acc_test "Account Message Signing - tampered mskid" "${failure_code}" \
        "$BAD_TOKEN" "account=${SIG_PARAMS}" "account=:${BAD_SIG}:"

    # tampered did: request still signed with the original device key
    BAD_TOKEN="$(acc_token "$alg" "$kid" "$pass_hex" "$mskid" "yyyyyyyyyyyyyyy")"
    BAD_SIG="$(acc_sig "$k_hex" "$(acc_base "$BAD_TOKEN" "$SIG_PARAMS")")"
    acc_test "Account Message Signing - tampered did" "${failure_code}" \
        "$BAD_TOKEN" "account=${SIG_PARAMS}" "account=:${BAD_SIG}:"

    # tampered signature: flip the first character of a valid signature
    local first="${RAW_SIG:0:1}" swap="A"
    [[ "$first" == "A" ]] && swap="B"
    acc_test "Account Message Signing - tampered signature" "${failure_code}" \
        "$TOKEN_VAL" "account=${SIG_PARAMS}" "account=:${swap}${RAW_SIG:1}:"

    # missing signature header
    acc_test "Account Message Signing - missing signature header" "${failure_code}" \
        "$TOKEN_VAL" "account=${SIG_PARAMS}"

    # label missmatch
    acc_test "Account Message Signing - label missmatch" "${failure_code}" \
        "$TOKEN_VAL" "sig1=${SIG_PARAMS}" "account=:${RAW_SIG}:"

    # unsupported algorithm
    local ALG_PARAMS='("@method" "approov-token");alg="hmac-sha512";created='"${CREATED}"';expires='"${EXPIRES}"
    BAD_SIG="$(acc_sig "$k_hex" "$(acc_base "$TOKEN_VAL" "$ALG_PARAMS")")"
    acc_test "Account Message Signing - unsupported alghorithm" "${failure_code}" \
        "$TOKEN_VAL" "account=${ALG_PARAMS}" "account=:${BAD_SIG}:"

    # expired signature timestamp
    local EXP_PARAMS='("@method" "approov-token");alg="hmac-sha256";created='"${CREATED}"';expires=1744292751'
    BAD_SIG="$(acc_sig "$k_hex" "$(acc_base "$TOKEN_VAL" "$EXP_PARAMS")")"
    acc_test "Account Message Signing - expired timestamp" "${failure_code}" \
        "$TOKEN_VAL" "account=${EXP_PARAMS}" "account=:${BAD_SIG}:"

    # future signature
    local FUT_PARAMS='("@method" "approov-token");alg="hmac-sha256";created=1999999999;expires='"${EXPIRES}"
    BAD_SIG="$(acc_sig "$k_hex" "$(acc_base "$TOKEN_VAL" "$FUT_PARAMS")")"
    acc_test "Account Message Signing - future signature" "${failure_code}" \
        "$TOKEN_VAL" "account=${FUT_PARAMS}" "account=:${BAD_SIG}:"


   	echo
	echo "Full request and response details are saved in:"
	echo "  ${LOGFILE}"

}

main "$@"

# Approov Backend Quickstart - Go  

This project provides a server-side example of Approov token verification for a protected backend API. It exposes a simple API that verifies Approov tokens before granting access to protected endpoints and demonstrates how the endpoints behave under the current Approov configuration:

 - `/unprotected` - no Approov token required.
 - `/token-check` - requires a valid Approov token.
 - `/token-binding` - requires a valid Approov token which is bound to a header value.
 - `/token-double-binding` - requires a valid Approov token which is bound to two header values.
 - `/account-message-signing` - requires a valid Approov token with an account signing secret message signing id, a `Signature` and a `Signature-Input` with `account` label.
 - `/message-signing` - requires a valid Approov token with an install public key, a `Signature` and a `Signature-Input`.
 - `/content-digest` - requires a valid Approov token, a `Content-Digest` header and a request body.


## Approov Token Verification Flow

1. **Token Request:**  
   The Approov SDK inside the mobile app securely communicates with the Approov Cloud Service to obtain a short-lived [Approov Token](https://ext.approov.io/docs/latest/approov-usage-documentation/#approov-tokens) (a signed JWT).  
   Additionally, you can use the CLI [token commands](https://ext.approov.io/docs/latest/approov-cli-tool-reference/#token-commands) to validate tokens, generate new ones, and set the data hash.

2. **Token Attachment:**  
   The app attaches this token to every API request using the `Approov-Token` HTTP header.

3. **Server Validation:**  
   The [server verifies](https://ext.approov.io/docs/latest/approov-usage-documentation/#approov-architecture) the token using the shared Approov secret, checking its:
    - Signature authenticity
    - Expiration (`exp` claim)
    - Other claims if configured

4. **Token Binding (Optional):**  
   [Token binding](https://ext.approov.io/docs/latest/approov-usage-documentation/#token-binding) is configured by the app via the Approov SDK, which hashes a chosen binding value (for example the `Authorization` header) and embeds it into the Approov token.  
   The protected API then computes the same hash from the incoming request and verifies that it matches the `pay` claim, preventing token reuse or replay attacks. For local testing, you can also generate example tokens with a binding using the Approov CLI.

5. **Request Decision:**   
      If all checks pass → the request is trusted and processed (`200 OK`).   
      If validation fails → the server responds with `401 Unauthorized`.

## Requirements

1. ***Approov account*** - If you're new, sign up for an [Approov trial account](https://approov.io/signup).
2. ***Approov CLI 3.6 initialized*** - Follow the [installation guide](https://ext.approov.io/docs/latest/approov-installation/#initializing-the-approov-cli) and confirm `approov whoami` works.
3. ***Install curl*** - Ensure the `curl` CLI is available.
4. ***Install openssl, xxd and jq*** - Ensure the `openssl`, `xxd` and `jq` CLIs are available.
4. You need to add your Approov config file to the project root:
```bash
approov secret -getBackendConfig approov-config.json
```
5. ***Register API domain*** - point Approov at your backend API (default: example.com):

   ```bash
approov api -add example.com
   ```

6. ***Install Docker*** - follow the official guide: [Docker docs](https://docs.docker.com/get-started/get-docker/)

7. ***Create .env file*** - paste you account message signing secret to .env, and than copy .env.example so there is a place to store the http port.
copy your base64 secret
```bash
approov secret -messageSigningKey get-base64
```
paste it into .env and copy file 
```bash
cp .env.example .env
```
## Try it yourself using Docker

*Once all requirements are met, run:*

```bash
chmod +x run_server.sh test.sh scripts/*.sh
bash run_server.sh
```


This script:
- Builds and starts the container via `scripts/build.sh` (`docker build` + `docker run`) and waits for `/approov-state` to be ready.

*Once finished, press `Ctrl+C` to stop log tailing; the container keeps running unless you stop it. Use `docker ps` to find the container name and `docker stop <container_name>` to stop it.*

### Automated and Manual Testing

*When the server is running (in a different terminal), validate the endpoints via the automated bash script or by running the manual checks below.*

```bash
bash test.sh
```

This script:
- Shows a menu with 4 options:
  - 1. basic test - runs all tests (such as approov-token, token-binding, token-double-binding, content-digest, message-signing) with the default keyset.
  - 2. main algorithms test - runs all tests 3 times with different algorithms (HS256, RS256, ES256).
  - 3. all algorithms test - runs all tests with all available algorithms (HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512).
  - 4. exit - exits the script.
- Verifies that the `approov` and `curl` commands are installed.
- Checks Approov status by calling `/approov-state` (enabled vs disabled).
- Runs endpoint tests against `/unprotected` (no token), `/token-check` (valid/invalid Approov tokens), `/token-binding` (token bound to `Authorization`), `/token-double-binding` (token bound to `Authorization` + `SessionId`), `/content-digest` (POST request with a body and a `Content-Digest` header) and `/message-signing` (token with public key, `Signature` and `Signature-input`).
- Logs full request/response details to `.config/logs/<timestamp>.log` or `.config/logs/<algorithm>_<timestamp>.log`.
- If you choose option 2 or 3, the Approov CLI will ask you to type `YES` to confirm keyset changes. For each algorithm, the script creates a keyset, attaches it to `example.com`, downloads the new `approov-config.json`, copies it into the container, restarts the server and runs all tests. Afterwards it removes `example.com` and the keyset. When all algorithms are done, it re-adds `example.com` with the default keyset and restarts the server.
- Script file works only when server was run with `run_server.sh` and the container is running.

#### *1. Unprotected Endpoint (No Approov)*

- The client sends a normal HTTP request.
- The server **does not verify** any Approov token or extra authentication header.
- This means **any client** (even tampered or unauthorized) can call the API if they know the URL.

*The following example shows how the API responds when no Approov protection is applied.*

```bash
curl -iX GET http://localhost:8088/unprotected
```

The response will be `200 OK` for this request:
```text
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache
```

#### *2. Approov Token Check*

- The client includes an `Approov-Token` (a short-lived JWT) in each API request header.
- The server verifies this token using the **Approov secret key** that is securely configured on the backend and checks:
    -  Token verification - confirms the token is signed by the Approov secret.
    -  Expiration (`exp` claim) - ensures the token is still valid.
- If the token is valid → the request is trusted.
- If it is invalid → the server returns `401 Unauthorized`.
- **Purpose**: Protect API endpoints so that only authentic, unmodified Approov-integrated apps can access them.

***The following example shows how the API responds when an Approov token is required.***

*Generate a valid Approov token:*

```bash
approov token -genExample example.com
```

*Use the generated token in the `Approov-Token` header and `/token-check` endpoint.*

```bash
curl -iX GET http://localhost:8088/token-check \
     -H "Approov-Token: valid_approov_token_here"
```

The response will be `200 OK` for this request:

```text
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache
```

*If you use an invalid or missing token, the server will respond with `401 Unauthorized`.*

#### *3. Approov Token Binding Check*

- The client sends two headers on authenticated API calls:
    - `Approov-Token`
    - `Authorization` – your auth token value (e.g., `ExampleAuthToken==`)
- The server verifies the token and ensures that the bound value matches what the app used.
- Prevents token replay - the Approov token cannot be reused or stolen for another session.
- **Use case:** Stronger protection for authenticated API calls tied to a specific user or device.

***The following example shows how the API responds when an Approov token with binding is required.***

*Generate a valid Approov token bound to the `Authorization` header:*

```bash
approov token -setDataHashInToken ExampleAuthToken== -genExample example.com
```

*Use the generated token with binding in the Approov-Token and Authorization headers when calling the /token-binding endpoint.*

```bash
curl -iX GET http://localhost:8088/token-binding \
     -H "Approov-Token: valid_approov_token_here" \
     -H "Authorization: ExampleAuthToken=="
```

The response will be `200 OK` for this request:

```text
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache
```

*If you use an invalid or missing header or token, the server will respond with `401 Unauthorized`.*

#### *Approov Token Binding Check with Two Different Bound Values*

- The client sends three headers on authenticated API calls:
    - `Approov-Token`
    - `Authorization`
    - `SessionId` - combined with the `Authorization` header to create a stronger binding.
- Both are included in the hash inside the Approov token. This means the server verifies a single hash that covers both authentication credentials.
- **Use case:** Stronger protection than a single binding by tying both headers together.

***The following example shows how the API responds when an Approov token with two bindings is required.***

*Generate a valid Approov token bound to the `Authorization` + `SessionId` headers:*

```bash
approov token -setDataHashInToken ExampleAuthToken==123 -genExample example.com
```

*Use the generated token with two bindings in the Approov-Token and Authorization headers when calling the `/token-double-binding` endpoint.*

```bash
curl -iX GET http://localhost:8088/token-double-binding \
     -H "Approov-Token: valid_approov_token_here" \
     -H "Authorization: ExampleAuthToken==" \
     -H "SessionId: 123"
```

The response will be `200 OK` for this request.

```text
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache
```

*If you use an invalid or missing header or token, the server will respond with `401 Unauthorized`.*



#### *4. Account Message Signing*
- The client sends three headers on authenticated API calls:
    - `Approov-Token`
    - `Signature`
    - `Signature-Input`
***To enable account message signing, write your message signing secret into .env file***

The server extract the secret from `.env`:
```env
APPROOV_ACCOUNT_MESSAGE=<your-base64-secret>
```
Or you can add it manually with 
```go 
approov.SetAccountSigningSecret("<your-base64-secret>")
```
The server checks that the `mskid` claim in the Approov token matches your account message signing Key ID. It then derives a per-device key from the account secret and the token's `did` claim, and uses that key to verify the HMAC signature under the `account` label.

- Proves the request was signed by an app that holds your account's message signing key.
- Ties every signature to a single device (`did`), so a signature from one device can't be reused for another.
- Uses timestamps (`created`, `expires`) to reject expired or future-dated requests.

`approov token -genExample` can't add `did` and `mskid` claims, so for a manual test you build the JWT yourself and sign it with a key from `approov-config.json`. The example and test file use HS256, but __account message signature work with any algorithms!__.

*Get your message signing Key ID (`mskid`) and the base64 secret:*

```bash
approov secret -messageSigningKey get-base64
```

*Save them in variables. Use the same secret for `APPROOV_ACCOUNT_MESSAGE` in `.env`. `DID` is any base64 device ID:*

```bash
MSKID="<your-key-id>"
SECRET_B64="<your-base64-secret>"
DID="ExampleApproovTokenDID=="
```

*Define two helpers for base64url encoding and decoding:*

```bash
b64url() { openssl base64 -e -A | tr '+/' '-_' | tr -d '='; }
b64url_decode() { local s="$1"; while (( ${#s} % 4 )); do s+="="; done; printf '%s' "$s" | tr '_-' '/+' | openssl base64 -d -A; }
```

*Find the key that signs tokens for `example.com` in `approov-config.json`. If the API uses the default keyset, `kid` is empty and the default key is used:*

```bash
KID=$(jq -r '.apis."example.com".kid' approov-config.json)
[[ -z "$KID" ]] && KID="_HS256"
KEY_HEX=$(b64url_decode "$(jq -r --arg kid "$KID" \
  '[.passJWKS.keys[]?, .defaultPassJWKS.keys[]?] | map(select(.kid == $kid))[0].k' approov-config.json)" \
  | xxd -p | tr -d '\n')
```

*Build the Approov token with `did` and `mskid` claims and sign it with that key:*

```bash
HEADER=$(printf '{"alg":"HS256","typ":"JWT","kid":"%s"}' "$KID" | b64url)
PAYLOAD=$(printf '{"exp":1999999999,"did":"%s","mskid":"%s"}' "$DID" "$MSKID" | b64url)
JWT_SIG=$(printf '%s.%s' "$HEADER" "$PAYLOAD" \
  | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$KEY_HEX" -binary | b64url)
TOKEN="${HEADER}.${PAYLOAD}.${JWT_SIG}"
```

*Derive the per-device key, `HMAC-SHA512(secret, did)`:*

```bash
SECRET_HEX=$(printf '%s' "$SECRET_B64" | openssl base64 -d -A | xxd -p | tr -d '\n')
DEVICE_KEY_HEX=$(b64url_decode "$DID" \
  | openssl dgst -sha512 -mac HMAC -macopt hexkey:"$SECRET_HEX" -binary | xxd -p | tr -d '\n')
```

*Define the signature parameters. Account message signing uses the `hmac-sha256` algorithm:*

```bash
SIG_PARAMS='("@method" "approov-token");alg="hmac-sha256";created=1744292750;expires=1999999999'
```

*Build the signature base. It uses the same format as install message signing, and you can add `@target-uri` here too:*

```bash
SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN}
\"@signature-params\": ${SIG_PARAMS}"
```

*Sign the base with the device key and Base64-encode it:*

```bash
SIG=$(printf '%s' "$SIG_BASE" \
  | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$DEVICE_KEY_HEX" -binary \
  | openssl base64 -A)
```

*Send the request. The `account` label tells the server to verify with the account message signing key:*

```bash
curl -iX GET http://localhost:8088/account-message-signing \
     -H "Approov-Token: ${TOKEN}" \
     -H "Signature: account=:${SIG}:" \
     -H "Signature-Input: account=${SIG_PARAMS}"
```

The response will be `200 OK` for this request:

```text
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache
```

*The server responds with `401 Unauthorized` if any of these are true:*
- *The token has no `mskid` or `did` claim, or `mskid` doesn't match your Key ID.*
- *The request was signed with a different secret or for a different `did`.*
- *Any signed part changed after signing, such as the method or token.*
- *The `Signature` or `Signature-Input` header is missing, or it doesn't use the `account` label.*
- *The `expires` time has passed or `created` is in the future.*
- *The algorithm isn't `hmac-sha256`.*



#### *5. Install Message Signing*
- The client sends three headers on authenticated API calls:
    - `Approov-Token`
    - `Signature`
    - `Signature-Input`

The server extracts the IPK (install public key) from the Approov token and verifies the signature using the Signature-Input parameters.

- Guarantees that query parameters, headers, and request bodies cannot be modified in transit without invalidating the signature.
- Even if an attacker steals an Approov-Token, they cannot use it because they do not have the private key stored on the genuine device.
- Prevents replay attacks: it uses timestamps (created, expires) to ensure that a recorded request cannot be captured and resent later.
- Signatures are generated for each request; only the public key stays the same.

The following example shows how the API responds when an Approov token with message signing is required.

*Generate a private key and derive its public key:*
```bash
openssl ecparam -name prime256v1 -genkey -noout -out private_key.pem
openssl ec -in private_key.pem -pubout -out public_key.pem
```
*Attach the public key to the Approov token and save the token in a variable:*

```bash
TOKEN=$(approov token -setIPK public_key.pem -genExample example.com | tail -n 1)
```

*Define the signature parameters. They list the request parts that are signed, the algorithm, and the validity window:*

```bash
SIG_PARAMS='("@method" "approov-token");alg="ecdsa-p256-sha256";created="1744292750";expires="1999999999"'
```

*Build the signature base. This is the exact text the client signs and the server rebuilds from the incoming request. Each line is `"component": value`, and the last line is always `@signature-params`, also you can add `@target-uri`:*

```bash
SIG_BASE="\"@method\": GET
\"approov-token\": ${TOKEN}
\"@signature-params\": ${SIG_PARAMS}"
```

*Sign the base with the private key. OpenSSL returns a DER-encoded ECDSA signature, but the server expects raw `r||s` (64 bytes), so convert it and Base64-encode it:*

```bash
SIG=$(printf '%s' "$SIG_BASE" \
  | openssl dgst -sha256 -sign private_key.pem \
  | openssl asn1parse -inform DER \
  | awk -F: '/INTEGER/ { h=$NF; while (length(h)<64) h="0" h; printf "%s", substr(h, length(h)-63) }' \
  | xxd -r -p \
  | openssl base64 -A)
```

*Send the request with the token, signature and signature input. The `install` label tells the server to verify with the install public key (IPK) inside the Approov token:*

```bash
curl -iX GET http://localhost:8088/message-signing \
     -H "Approov-Token: ${TOKEN}" \
     -H "Signature: install=:${SIG}:" \
     -H "Signature-Input: install=${SIG_PARAMS}"
```

The response will be `200 OK` for this request:

```text
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache
```

*The server responds with `401 Unauthorized` if any of these are true:*
- *Any signed part changed after signing, such as the method or token.*
- *The `Signature` or `Signature-Input` header is missing.*
- *The signature was made with a key that doesn't match the IPK in the token.*
- *The `expires` time has passed.*
- *The algorithm isn't supported, such as `ecdsa-p384-sha384`.*




#### *6. Content-Digest*
- The client sends the following:
    - `Approov-Token`
    - `Content-Digest`
    - `Content`

The server hashes the request body and compares it with the `Content-Digest` header. The digest can also be included in the `Signature`.
<!--For `Content-Digest` you need to generate a message signing request, you can reuse the existing Approov token.-->

*You need to hash your request body to create the `Content-Digest` header:*
```bash
CONTENT='{"key": "value", "id": 123}'
RAW_CONTENT_DIGEST="$(printf '%s' "${CONTENT}" | openssl dgst -sha256 -binary | openssl base64 -A)"
CONTENT_DIGEST="sha-256=:${RAW_CONTENT_DIGEST}:"
```

*Send the request with the token, content digest and the content.*

```bash
curl -iX POST http://localhost:8088/content-digest \
     -H "Content-Type: application/json" \
     -H "Approov-Token: ${TOKEN}" \
     -H "Content-Digest: ${CONTENT_DIGEST}" \
     -d "${CONTENT}"
```

#### *7. How to change a keyset* 
To create a new keyset you can use the following command, where `<algorithm_name>` is the algorithm you want to use for the keyset (for example: HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512):
```bash
approov keyset -add <algorithm_name>
```
You can find the currently available algorithms by running the `approov keyset -help` command.

```bash
approov api -add example.com -keySetKID <key_set_id>  
```
You can find the keyset ID by running the `approov keyset -list` command.

You also need to download the new `approov-config.json` file and restart the server:
```bash 
approov secret -getBackendConfig approov-config.json  
```

*If you want to remove a keyset,*
just run the following commands:
```bash
approov api -add example.com
approov keyset -remove -kid <key_set_id>
```
This sets the default keyset for `example.com` and removes the keyset with the specified ID.

***YOU CAN'T REMOVE A KEYSET WHILE IT IS ATTACHED TO ANY API.***

#### *8. Approov Annotation mode*

In annotation mode the package never blocks because of a failed check. It verifies the request, attaches the result in the Approov-Result header and forwards the original request to the backend. The backend decides what to do.

To turn on Annotation Mode you can use:
```go
approov.AnnotateModeEnable()
```
*Table of request*

You will find base64 encoded: `Approov-Result` in your request containing the following fields:
| Field | Type | Possible Output |
| :--- | :--- | :--- |
| `tokenResult` | `string` | `PASS` or `ERROR` |
| `tokenVerification` | `[]string` | Token details and claims: `alg`, `kid`, `typ`, `exp`, `ip`, `did`, `anno`, `ipk`, `mskid`, `arc` |
| `bindingResult` | `string` | `PASS` or `ERROR` |
| `installMessageSigningMode` | `string` | `PASS` or `ERROR` |
| `accountMessageSigningResult` | `string` | `PASS` or `ERROR` |

*Errors Explanations*

| Error Name | Description |
| :--- | :--- |
| `NOT_REQUIRED` | Skipped because it is not required by the policy. |
| `SKIPPED` | Skipped because the request failed an earlier verification step. |
| `FAIL` | A fail key was used to sign the token. |
| `INVALID_SIG` | Invalid token or message signing signature. |
| `INVALID_ALG` | Invalid token or message signing algorithm. |
| `EXPIRED` | Expired token or message signature. |
| `INVALID_CLAIM` | Invalid token claim. |
| `NO_KID` | No suitable Key ID (`kid`) found; update your `approov-config` file. |
| `NO_IPK` | Missing `ipk` in the token. |
| `NO_SIGNATURE` | Missing signature in the request. |
| `NO_MSKID` | Missing `mskid` in the token. |
| `NO_DID` | Missing device ID in the request. |
| `NO_CONTENT` | Missing request body (required when a content digest policy is enabled). |



#### *Useful information*
*If you want to see approov errors output, use command below*
```Go
approov.EnableOutputError()
```
*Also, you can read more about package endpoint policy here [POLICY](https://github.com/approov/quickstart-golang-token-check/blob/refactor/golang-package/POLICY.md)*
## Reporting Issues

**Environments where the quickstart was tested:**
```text
* Runtime: go1.27.1 darwin/arm64
* Build Tool: Go Toolchain 1.27.1
```

If you encounter any problems while following this guide, or have any other concerns, please let us know by opening an issue [here](https://github.com/approov/quickstart-golang-token-check/issues) and we will be happy to assist you.

## Useful Links

* [Approov QuickStarts](https://approov.io/resource/quickstarts/)
* [Approov Docs](https://ext.approov.io/docs)
* [Approov Blog](https://approov.io/blog)
* [Approov Resources](https://approov.io/resource/)
* [Approov Customer Stories](https://approov.io/customer)
* [Approov Support](https://approov.io/info/technical-support)
* [About Us](https://approov.io/company)
* [Contact Us](https://approov.io/info/contact)

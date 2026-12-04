#!/usr/bin/env bash
# Proves that demo-a-reader can read secret/demo-a and nothing else.
# Needs a fresh Vault dev server. Never prints a token.
# Usage: ROOT_TOKEN=<dev root token> ./check-policy.sh
set -uo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
: "${ROOT_TOKEN:?Set ROOT_TOKEN to the dev server root token}"
unset VAULT_TOKEN   # only as_root, as_reader and as_broad may set it
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

READER_TOKEN=""
BROAD_TOKEN=""
STATUS=""
BODY=""
passed=0
failed=0

# --- Requests ---------------------------------------------------------------

# api METHOD PATH [JSON]: sets STATUS (000 = no HTTP response) and BODY.
api() {
  local method=$1 path=$2 json=${3:-} out
  local args=(-s -K - --max-time 10 -X "$method" -w '\n%{http_code}')
  [[ -n "$json" ]] && args+=(-H 'Content-Type: application/json' --data "$json")
  # The token goes in through stdin so it never appears in the process list.
  out=$(printf 'header = "X-Vault-Token: %s"\n' "${VAULT_TOKEN:?no token set}" |
    curl "${args[@]}" "$VAULT_ADDR/v1/$path")
  STATUS=${out##*$'\n'}
  BODY=${out%$'\n'*}
}

# Each identity sets VAULT_TOKEN for a single request only.
as_root()   { VAULT_TOKEN="$ROOT_TOKEN" api "$@"; }
as_reader() { VAULT_TOKEN="$READER_TOKEN" api "$@"; }
as_broad()  { VAULT_TOKEN="$BROAD_TOKEN" api "$@"; }

# --- Results ----------------------------------------------------------------

pass() { passed=$((passed + 1)); printf 'PASS  %-46s %s\n' "$1" "$2"; }
fail() { failed=$((failed + 1)); printf 'FAIL  %-46s %s\n' "$1" "$2"; }
die()  { echo "ABORT $1" >&2; exit 2; }

# Passes only on a genuine policy denial.
expect_denied() {
  local label=$1; shift
  "$@"
  case "$STATUS" in
    403)
      if [[ "$BODY" == *"invalid token"* ]]; then
        fail "$label" "403, but the token is invalid"
      elif [[ "$BODY" == *"permission denied"* ]]; then
        pass "$label" "403 permission denied"
      else
        fail "$label" "403 without 'permission denied'"
      fi ;;
    2??) fail "$label" "$STATUS UNEXPECTED SUCCESS" ;;
    000) fail "$label" "connection error, not a denial" ;;
    400) fail "$label" "400 malformed request, not a denial" ;;
    404) fail "$label" "404 not found, not a denial" ;;
    *)   fail "$label" "unexpected status $STATUS" ;;
  esac
}

# expect_status CODE LABEL COMMAND...
expect_status() {
  local want=$1 label=$2; shift 2
  "$@"
  if [[ "$STATUS" == "$want" ]]; then pass "$label" "$STATUS as expected"
  else fail "$label" "got $STATUS, expected $want"; fi
}

# A setup step that fails makes later results meaningless, so stop.
setup() {
  local label=$1; shift
  "$@"
  [[ "$STATUS" == 2?? ]] || die "setup failed: $label (status $STATUS)"
  echo "SETUP $label"
}

# --- Helpers ----------------------------------------------------------------

# Wraps HCL text as the JSON body that the policy API expects.
policy_json() {
  local hcl=${1//$'\r'/}
  hcl=${hcl//\\/\\\\}
  hcl=${hcl//\"/\\\"}
  hcl=${hcl//$'\t'/\\t}
  hcl=${hcl//$'\n'/\\n}
  printf '{"policy":"%s"}' "$hcl"
}

# new_token POLICY: sets NEW_TOKEN after checking it has that policy only.
new_token() {
  setup "create token with policy $1" as_root POST auth/token/create \
    "{\"policies\":[\"$1\"],\"no_default_policy\":true,\"ttl\":\"15m\"}"
  [[ "$BODY" == *"\"policies\":[\"$1\"]"* ]] || die "token does not have exactly one policy: $1"
  NEW_TOKEN=$(sed -n 's/.*"client_token":"\([^"]*\)".*/\1/p' <<<"$BODY")
  [[ -n "$NEW_TOKEN" ]] || die "no token in response"
  echo "      token policies: [$1]"
}

DUMMY='{"data":{"value":"dummy"}}'
CHANGED='{"data":{"value":"changed"}}'
VALID_POLICY=$(policy_json 'path "secret/data/example" { capabilities = ["read"] }')

# --- Checks -----------------------------------------------------------------

echo "== 0. Preconditions"
as_root GET sys/health
[[ "$STATUS" == 200 ]] || die "Vault is not ready at $VAULT_ADDR (status $STATUS)"
echo "      Vault version: $(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' <<<"$BODY")"
as_root GET sys/mounts/secret
[[ "$STATUS" == 200 ]] || die "cannot read the secret/ mount (status $STATUS): check ROOT_TOKEN"
[[ "$BODY" == *'"options":{"version":"2"}'* ]] || die "secret/ is not KV v2"
echo "      secret/ is KV v2"
for s in demo-a demo-b; do
  as_root GET "secret/metadata/$s"
  [[ "$STATUS" == 404 ]] || die "$s already exists (status $STATUS): restart the dev server"
done
echo "      demo-a and demo-b do not exist"
setup "write policy demo-a-reader" as_root PUT sys/policies/acl/demo-a-reader \
  "$(policy_json "$(<demo-a-reader.hcl)")"
new_token demo-a-reader; READER_TOKEN=$NEW_TOKEN

echo; echo "== 1. Restricted token, secrets absent (needs 'create')"
# 404 shows the token works and may read this path: there is just nothing there.
expect_status 404 "control: read absent demo-a" as_reader GET secret/data/demo-a
expect_denied "create demo-a" as_reader POST secret/data/demo-a "$DUMMY"
expect_denied "create demo-b" as_reader POST secret/data/demo-b "$DUMMY"

echo; echo "== 2. Root creates the secrets"
setup "create demo-a" as_root POST secret/data/demo-a "$DUMMY"
setup "create demo-b" as_root POST secret/data/demo-b "$DUMMY"

echo; echo "== 3. Restricted token, secrets present (needs 'update')"
expect_status 200 "read demo-a" as_reader GET secret/data/demo-a
expect_denied "read demo-b" as_reader GET secret/data/demo-b
expect_denied "overwrite demo-a" as_reader POST secret/data/demo-a "$CHANGED"
expect_denied "overwrite demo-b" as_reader POST secret/data/demo-b "$CHANGED"

echo; echo "== 4. Restricted token, policy administration"
setup "create policy assessment-existing" as_root PUT sys/policies/acl/assessment-existing "$VALID_POLICY"
expect_denied "list policies" as_reader GET 'sys/policies/acl?list=true'
expect_denied "read policy assessment-existing" as_reader GET sys/policies/acl/assessment-existing
expect_denied "create policy assessment-new" as_reader PUT sys/policies/acl/assessment-new "$VALID_POLICY"
expect_denied "update policy assessment-existing" as_reader PUT sys/policies/acl/assessment-existing "$VALID_POLICY"
expect_denied "delete policy assessment-existing" as_reader DELETE sys/policies/acl/assessment-existing
expect_status 200 "control: token still reads demo-a" as_reader GET secret/data/demo-a

echo; echo "== 5. Comparison: the original broad policy"
echo "      (200 here demonstrates the problem that demo-a-reader fixes)"
setup "write policy original-broad" as_root PUT sys/policies/acl/original-broad \
  "$(policy_json 'path "secret/data/*" { capabilities = ["read", "update"] }')"
new_token original-broad; BROAD_TOKEN=$NEW_TOKEN
expect_status 200 "broad policy reads demo-b" as_broad GET secret/data/demo-b
expect_status 200 "broad policy overwrites demo-b" as_broad POST secret/data/demo-b "$CHANGED"
expect_denied "broad policy creates absent demo-c" as_broad POST secret/data/demo-c "$DUMMY"

echo; echo "RESULT: $passed passed, $failed failed"
[[ "$failed" -eq 0 ]]

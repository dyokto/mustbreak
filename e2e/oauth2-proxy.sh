#!/usr/bin/env bash
# Runs MB-12 and MB-45 to MB-47 against oauth2-proxy, a web client: mustbreak
# is its OIDC provider and the browser, and starts each login at
# /oauth2/start. Builds oauth2-proxy at OAUTH2_PROXY_VERSION and compares each
# status with e2e/expect/oauth2-proxy-<version>.txt.
#
# MB-13 is left out because it needs RFC 9207, which oauth2-proxy does not
# implement, and MB-17 because it needs a client that shows the user's
# attributes. oauth2-proxy only sends a nonce with
# --insecure-oidc-skip-nonce=false, which MB-47 needs.
set -euo pipefail
cd "$(dirname "$0")/.."

version=${OAUTH2_PROXY_VERSION:-v7.15.6}
bin=${MUSTBREAK:-./mustbreak}
expect=${EXPECT:-e2e/expect/oauth2-proxy-$version.txt}
work=$(mktemp -d "${TMPDIR:-/tmp}/mustbreak.XXXXXX")
pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true' EXIT

GOBIN=$work go install "github.com/oauth2-proxy/oauth2-proxy/v7@$version"

# mustbreak's hostile OP listens on 127.0.0.1:8443 once the run starts, so
# discovery is skipped and its endpoints are given here.
op=http://127.0.0.1:8443
"$work/oauth2-proxy" \
  --http-address=127.0.0.1:4180 \
  --provider=oidc --client-id=web --client-secret=web-secret \
  --oidc-issuer-url="$op" --skip-oidc-discovery \
  --login-url="$op/authorize" --redeem-url="$op/token" \
  --oidc-jwks-url="$op/jwks" --profile-url="$op/userinfo" \
  --redirect-url=http://127.0.0.1:4180/oauth2/callback \
  --cookie-secret=mustbreak-e2e-cookie-secret-32by --cookie-secure=false \
  --email-domain='*' --insecure-oidc-allow-unverified-email \
  --insecure-oidc-skip-nonce=false \
  --upstream=static://200 --skip-provider-button \
  >"$work/oauth2-proxy.log" 2>&1 &
pid=$!
for _ in $(seq 30); do
  curl -s -o /dev/null http://127.0.0.1:4180/ping && break
  sleep 1
done

"$bin" client --login-url 'http://127.0.0.1:4180/oauth2/start?rd=/' --case MB-12,MB-45,MB-46,MB-47 --json >"$work/client.json"

jq -r '.results[] | "\(.id) \(.status)"' "$work/client.json" >"$work/got.txt"
if ! diff -u "$expect" "$work/got.txt"; then
  jq -r '.results[] | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/client.json"
  tail -n 20 "$work/oauth2-proxy.log"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

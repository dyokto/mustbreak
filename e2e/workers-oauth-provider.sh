#!/usr/bin/env bash
# Runs the authorization server cases against @cloudflare/workers-oauth-provider
# (locked in e2e/workers-oauth-provider/package-lock.json) in workerd, started
# with `wrangler dev` on loopback, and compares each status with the expected
# file. Needs node. MB-05 is left out: the library relies on Cloudflare's network
# (global_fetch_strictly_public) to keep fetches off private addresses, and
# workerd on a developer's machine does not do that.
set -euo pipefail
cd "$(dirname "$0")/.."

bin=${MUSTBREAK:-./mustbreak}
expect=${EXPECT:-e2e/expect/workers-oauth-provider-v1.5.0.txt}
work=$(mktemp -d "${TMPDIR:-/tmp}/mustbreak.XXXXXX")
pid=
trap '[ -z "$pid" ] || kill "$pid" 2>/dev/null || true' EXIT

dir=e2e/workers-oauth-provider
npm ci --prefix "$dir" --ignore-scripts --no-audit --no-fund --silent
issuer=http://127.0.0.1:8195
idp=https://127.0.0.1:8196

# The library takes an ID-JAG issuer and client documents over https only, so
# mustbreak's listener serves TLS with a certificate from a CA made here.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=mustbreak-e2e-ca -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=mustbreak -keyout "$work/tls.key" -out "$work/tls.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$work/san.ext"
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -days 2 -extfile "$work/san.ext" -out "$work/tls.pem" 2>/dev/null

# wrangler writes only under $work and sends nothing.
NODE_EXTRA_CA_CERTS="$work/ca.pem" WRANGLER_SEND_METRICS=false WRANGLER_LOG_PATH="$work/logs" WRANGLER_REGISTRY_PATH="$work/registry" CI=1 \
  node "$dir/node_modules/wrangler/bin/wrangler.js" dev --cwd "$dir" --ip 127.0.0.1 --port 8195 \
  --persist-to "$work/state" --var "ISSUER:$issuer" --var "IDP:$idp" >"$work/wrangler.log" 2>&1 &
pid=$!
for _ in $(seq 60); do
  curl -fs "$issuer/setup" >"$work/clients.json" 2>/dev/null && break
  sleep 1
done

jq -r --arg issuer "$issuer" --arg idp "$idp" --arg work "$work" '{
  issuer: $issuer,
  public_client: {id: .public, redirect_uri: "https://client.mustbreak.invalid/callback"},
  confidential_client: {id: .confidential, secret: .secret, redirect_uri: "https://client.mustbreak.invalid/callback"},
  listen: "127.0.0.1:8196",
  public_url: $idp,
  tls: {cert: ($work + "/tls.pem"), key: ($work + "/tls.key")},
  idjag: {subject: "mb-alice", resource: ($issuer + "/mcp")},
  resource: ($issuer + "/mcp")
}' "$work/clients.json" >"$work/profile.yaml" # JSON is YAML

"$bin" as --profile "$work/profile.yaml" \
  --case MB-06,MB-07,MB-08,MB-09,MB-10,MB-11,MB-14,MB-15,MB-16,MB-19,MB-21,MB-22,MB-23,MB-38,MB-39,MB-40,MB-41 --json >"$work/as.json"
jq -r '.results[] | "\(.id) \(.status)"' "$work/as.json" >"$work/got.txt"
if ! diff -u "$expect" "$work/got.txt"; then
  jq -r '.results[] | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/as.json"
  tail -n 30 "$work/wrangler.log"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

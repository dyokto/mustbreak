#!/usr/bin/env bash
# Runs the client cases against the MCP client in modelcontextprotocol/go-sdk
# (the version pinned in e2e/gosdk-client/go.mod) and compares each status
# with e2e/expect/go-sdk.txt. MB-33 runs on its own, with the client set up
# with pre-registered credentials; the other cases use dynamic registration.
set -euo pipefail
cd "$(dirname "$0")/.."

bin=${MUSTBREAK:-./mustbreak}
work=$(mktemp -d "${TMPDIR:-/tmp}/mustbreak.XXXXXX")
(cd e2e/gosdk-client && go build -o "$work/gosdk-client" .)

"$bin" client --run "$work/gosdk-client {url}" --json >"$work/dcr.json"
"$bin" client --run "$work/gosdk-client {url} {client_id} {client_secret} {issuer}" --case MB-33 --json >"$work/registered.json"
# Without the credentials MB-33 is a skip; the second run has its result.
jq -s '{results: ([.[0].results[] | select(.id != "MB-33")] + .[1].results | sort_by(.id))}' \
  "$work/dcr.json" "$work/registered.json" >"$work/client.json"

jq -r '.results[] | "\(.id) \(.status)"' "$work/client.json" >"$work/got.txt"
if ! diff -u e2e/expect/go-sdk.txt "$work/got.txt"; then
  jq -r '.results[] | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/client.json"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

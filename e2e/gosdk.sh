#!/usr/bin/env bash
# Runs the client cases against the MCP client in modelcontextprotocol/go-sdk
# (the version pinned in e2e/gosdk-client/go.mod) and compares each status
# with e2e/expect/go-sdk.txt.
set -euo pipefail
cd "$(dirname "$0")/.."

bin=${MUSTBREAK:-./mustbreak}
work=$(mktemp -d)
(cd e2e/gosdk-client && go build -o "$work/gosdk-client" .)

"$bin" client --run "$work/gosdk-client {url}" --json >"$work/client.json"

jq -r '.results[] | "\(.id) \(.status)"' "$work/client.json" >"$work/got.txt"
if ! diff -u e2e/expect/go-sdk.txt "$work/got.txt"; then
  jq -r '.results[] | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/client.json"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

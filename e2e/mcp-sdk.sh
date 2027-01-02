#!/usr/bin/env bash
# Runs the resource server and client cases against an MCP SDK and compares
# each status with its file in e2e/expect/.
#
#   e2e/mcp-sdk.sh python       MCP Python SDK, locked in e2e/python-sdk/server.py.lock (needs uv)
#   e2e/mcp-sdk.sh typescript   MCP TypeScript SDK, locked in e2e/typescript-sdk/package-lock.json (needs node)
#
# The server has one tool behind the SDK's bearer auth, with e2e/tokenas as the
# issuer (it puts the RFC 8707 resource in aud). The client connects to
# mustbreak once per attempt: with dynamic registration, for MB-33 with a
# pre-registered client, and for MB-49 with its tokens stored on disk.
set -euo pipefail
cd "$(dirname "$0")/.."

sdk=${1:?python or typescript}
bin=${MUSTBREAK:-./mustbreak}
work=$(mktemp -d "${TMPDIR:-/tmp}/mustbreak.XXXXXX")
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

as=127.0.0.1:8190
port=8191
go build -o "$work/tokenas" ./e2e/tokenas
"$work/tokenas" -listen "$as" >"$work/tokenas.log" 2>&1 &
pids+=($!)

rs=MB-03,MB-18,MB-34,MB-35,MB-36,MB-37
mkdir "$work/store"
case $sdk in
python)
  expect=${EXPECT:-e2e/expect/python-sdk-v2.4.1.txt}
  uv sync --locked --quiet --script e2e/python-sdk/server.py
  # client.py runs in the same locked environment.
  python=$(uv python find --script e2e/python-sdk/server.py)
  server=("$python" e2e/python-sdk/server.py --port "$port" --issuer "http://$as")
  client=("$python" e2e/python-sdk/client.py)
  registered="--client-id {client_id} --client-secret {client_secret} --issuer {issuer}"
  rs=$rs,MB-48 # server.py leaves the host to the SDK
  ;;
typescript)
  expect=${EXPECT:-e2e/expect/typescript-sdk-v2.6.0.txt}
  npm ci --prefix e2e/typescript-sdk --ignore-scripts --no-audit --no-fund --silent
  server=(node e2e/typescript-sdk/server.mjs "$port" "http://$as")
  client=(node e2e/typescript-sdk/client.mjs)
  registered="--client {client_id} {client_secret} {issuer}"
  ;;
*)
  echo "unknown SDK: $sdk" >&2
  exit 1
  ;;
esac

"${server[@]}" >"$work/server.log" 2>&1 &
pids+=($!)
for _ in $(seq 60); do
  curl -s -o /dev/null "http://127.0.0.1:$port/mcp" && break
  sleep 1
done

cat >"$work/rs.yaml" <<PROFILE
issuer: http://$as
confidential_client: { id: confidential-client, secret: s3cret }
resource: http://127.0.0.1:$port/mcp
PROFILE
run=$(printf '%q ' "${client[@]}")
log="2>>'$work/client.log'"
runs=()
"$bin" rs --profile "$work/rs.yaml" --case "$rs" --json >"$work/rs.json" &
runs+=($!)
"$bin" client --listen 127.0.0.1:8194 --run "$run {url} $log" --case MB-01,MB-02,MB-13,MB-42,MB-43 --json >"$work/dcr.json" &
runs+=($!)
"$bin" client --listen 127.0.0.1:8195 --run "$run {url} $registered $log" --case MB-33 --json >"$work/registered.json" &
runs+=($!)
"$bin" client --listen 127.0.0.1:8196 --run "$run {url} --store '$work/store' $log" --case MB-49 --json >"$work/stored.json" &
runs+=($!)
for p in "${runs[@]}"; do wait "$p"; done

results=("$work"/{rs,dcr,registered,stored}.json)
jq -rs '[.[].results[]] | sort_by(.id)[] | "\(.id) \(.status)"' "${results[@]}" >"$work/got.txt"
if ! diff -u "$expect" "$work/got.txt"; then
  jq -rs '[.[].results[]] | sort_by(.id)[] | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "${results[@]}"
  tail -n 40 "$work/server.log" "$work/client.log"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

#!/usr/bin/env bash
# Runs the resource server cases and MB-49 against FastMCP (the version locked
# in e2e/fastmcp/server.py.lock) and compares each status with
# e2e/expect/fastmcp-4.2.7.txt. Needs uv.
#
# FASTMCP_REF=<commit> runs a commit of PrefectHQ/fastmcp instead of the
# locked release; set EXPECT to its expect file.
#
# Two FastMCP servers sit behind its own JWTVerifier, with e2e/tokenas as the
# issuer (it puts the RFC 8707 resource in aud):
#   verifier  MB-03, MB-18, MB-36 and MB-37: what JWTVerifier accepts;
#             MB-34 and MB-35: what the HTTP transport accepts;
#             MB-48: where it listens (server.py leaves the host to FastMCP)
#   proxy     MB-04: what a FastMCP proxy, with its defaults, sends to the
#             upstream MCP server it fronts (mustbreak's listener)
# and for MB-49 its OAuth client connects to mustbreak (client.py).
set -euo pipefail
cd "$(dirname "$0")/.."

bin=${MUSTBREAK:-./mustbreak}
expect=${EXPECT:-e2e/expect/fastmcp-4.2.7.txt}
work=$(mktemp -d "${TMPDIR:-/tmp}/mustbreak.XXXXXX")
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

as=127.0.0.1:8190
go build -o "$work/tokenas" ./e2e/tokenas
"$work/tokenas" -listen "$as" >"$work/tokenas.log" 2>&1 &
pids+=($!)

if [ -n "${FASTMCP_REF:-}" ]; then
  # Run as a plain file, so the script's own fastmcp pin does not apply.
  python=(uv run --quiet --no-project --with "fastmcp @ git+https://github.com/PrefectHQ/fastmcp@$FASTMCP_REF" python)
else
  uv sync --locked --quiet --script e2e/fastmcp/server.py
  # client.py runs in the same locked environment.
  python=("$(uv python find --script e2e/fastmcp/server.py)")
fi
run=("${python[@]}" e2e/fastmcp/server.py)
"${run[@]}" --help >/dev/null # build once before the servers start
serve() { # kind port [args...]
  local kind=$1 port=$2
  shift 2
  "${run[@]}" "$kind" --port "$port" --issuer "http://$as" "$@" \
    >"$work/fastmcp-$kind.log" 2>&1 &
  pids+=($!)
}
serve verifier 8191
serve proxy 8193 --upstream http://127.0.0.1:8192/upstream

for port in 8191 8193; do
  for _ in $(seq 120); do
    curl -s -o /dev/null "http://127.0.0.1:$port/mcp" && break
    sleep 1
  done
done

profile() { # port
  cat <<EOF
issuer: http://$as
confidential_client: { id: confidential-client, secret: s3cret }
resource: http://127.0.0.1:$1/mcp
listen: 127.0.0.1:8192
public_url: http://127.0.0.1:8192
rs:
  upstream: { tool: echo, arguments: { text: mustbreak } }
EOF
}
profile 8191 >"$work/verifier.yaml"
profile 8193 >"$work/proxy.yaml"

"$bin" rs --profile "$work/verifier.yaml" --case MB-03,MB-18,MB-34,MB-35,MB-36,MB-37,MB-48 --json >"$work/verifier.json"
"$bin" rs --profile "$work/proxy.yaml" --case MB-04 --json >"$work/proxy.json"

mkdir "$work/tokens"
client=$(printf '%q ' "${python[@]}" e2e/fastmcp/client.py --store "$work/tokens")
"$bin" client --listen 127.0.0.1:8194 --run "$client {url} 2>>'$work/fastmcp-client.log'" --case MB-49 --json >"$work/client.json"

jq -rs '[.[].results[]] | sort_by(.id)[] | "\(.id) \(.status)"' "$work"/{verifier,proxy,client}.json >"$work/got.txt"
if ! diff -u "$expect" "$work/got.txt"; then
  jq -rs '[.[].results[]] | sort_by(.id)[] | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work"/{verifier,proxy,client}.json
  tail -n 20 "$work"/fastmcp-*.log
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

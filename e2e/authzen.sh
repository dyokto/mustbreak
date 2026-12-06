#!/usr/bin/env bash
# Runs MB-20 against an AuthZEN PDP in docker and compares the status with
# an expect file.
#
#   e2e/authzen.sh opa      opa-authzen-plugin, with e2e/authzen/opa/
#   e2e/authzen.sh openfga  OpenFGA with the experimental authzen flag
#
# OPA_IMAGE / OPENFGA_IMAGE override the image; EXPECT the expect file. Each
# PDP is set up so mb-alice may read mb-doc, the complete request MB-20
# sends before the broken ones.
set -euo pipefail
cd "$(dirname "$0")/.."

target=${1:?usage: e2e/authzen.sh opa|openfga}
bin=${MUSTBREAK:-./mustbreak}
port=8280
name=mustbreak-pdp-$target
work=$(mktemp -d "${TMPDIR:-/tmp}/mustbreak.XXXXXX")
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

wait_http() { # url
  for _ in $(seq 60); do
    curl -s -o /dev/null "$1" && return 0
    sleep 1
  done
  echo "e2e: $1 did not come up" >&2
  docker logs "$name" >&2 || true
  return 1
}

case $target in
opa)
  image=${OPA_IMAGE:-ghcr.io/dyokto/opa-authzen-plugin:0.13.0}
  expect=${EXPECT:-e2e/expect/opa-authzen-plugin-0.13.0.txt}
  docker run -d --name "$name" -p "127.0.0.1:$port:8181" \
    -v "$PWD/e2e/authzen/opa:/e2e:ro" "$image" \
    run --server --addr 0.0.0.0:8181 --config-file /e2e/config.yaml /e2e/policy.rego >/dev/null
  wait_http "http://127.0.0.1:$port/health"
  url=http://127.0.0.1:$port
  ;;
openfga)
  image=${OPENFGA_IMAGE:-openfga/openfga:v1.23.0}
  expect=${EXPECT:-e2e/expect/openfga-v1.23.0.txt}
  docker run -d --name "$name" -p "127.0.0.1:$port:8080" "$image" run --experimentals=authzen >/dev/null
  fga=http://127.0.0.1:$port
  wait_http "$fga/healthz"
  store=$(curl -sf -X POST "$fga/stores" -d '{"name":"mustbreak"}' | jq -r .id)
  curl -sf -X POST "$fga/stores/$store/authorization-models" -d '{
    "schema_version": "1.1",
    "type_definitions": [
      {"type": "user"},
      {"type": "document", "relations": {"read": {"this": {}}},
       "metadata": {"relations": {"read": {"directly_related_user_types": [{"type": "user"}]}}}}
    ]}' >/dev/null
  curl -sf -X POST "$fga/stores/$store/write" \
    -d '{"writes":{"tuple_keys":[{"user":"user:mb-alice","relation":"read","object":"document:mb-doc"}]}}' >/dev/null
  # OpenFGA serves AuthZEN per store: /stores/{id}/access/v1/evaluation.
  url=$fga/stores/$store
  ;;
*)
  echo "usage: e2e/authzen.sh opa|openfga" >&2
  exit 2
  ;;
esac

"$bin" pdp --url "$url" --json >"$work/pdp.json"
jq -r '.results[] | "\(.id) \(.status)"' "$work/pdp.json" >"$work/got.txt"
if ! diff -u "$expect" "$work/got.txt"; then
  jq -r '.results[] | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/pdp.json"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

#!/usr/bin/env bash
# Runs the CIMD cases (MB-05 to MB-08, MB-21 to MB-23) against Keycloak's
# experimental CIMD support and compares each status with the expected file.
#
#   KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:26.8.2 EXPECT=e2e/expect/keycloak-26.8.2.txt e2e/keycloak.sh
#
# Keycloak and mustbreak both run in containers, on two docker networks:
# 11.250.0.0/24 stands in for the internet (no special-use address, RFC 6890,
# so a compliant AS fetches from it) and 10.250.0.0/24 is the private network
# MB-05 points at. Both of mustbreak's addresses are in the realm's trusted
# domains, so a refusal of the private one comes from the address check and
# not from the allow list. The realm turns on http client_id URLs; that is
# separate from the address check.
set -euo pipefail
cd "$(dirname "$0")/.."

expect=${EXPECT:?set EXPECT to a file under e2e/expect}
image=${KEYCLOAK_IMAGE:?set KEYCLOAK_IMAGE}
runner=alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
work=$(mktemp -d)

# The binary runs in the runner image, so build it static for linux.
CGO_ENABLED=0 GOOS=linux go build -o "$work/mustbreak" .
cp e2e/keycloak-as.yaml "$work/profile.yaml"

cleanup() {
  docker logs mustbreak-keycloak >"$work/keycloak.log" 2>&1 || true
  docker rm -f mustbreak-keycloak mustbreak-run >/dev/null 2>&1 || true
  docker network rm mustbreak-public mustbreak-private >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create --subnet 11.250.0.0/24 mustbreak-public >/dev/null
docker network create --subnet 10.250.0.0/24 mustbreak-private >/dev/null

docker create --name mustbreak-keycloak --network mustbreak-public --ip 11.250.0.2 \
  -v "$PWD/e2e/keycloak-realm.json:/opt/keycloak/data/import/mb.json:ro" \
  "$image" start-dev --features=cimd --import-realm >/dev/null
docker network connect --ip 10.250.0.2 mustbreak-private mustbreak-keycloak
docker start mustbreak-keycloak >/dev/null

ready=
for _ in $(seq 1 300); do
  if docker exec mustbreak-keycloak bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080' 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [ -z "$ready" ]; then
  docker logs mustbreak-keycloak 2>&1 | tail -50
  echo "Keycloak did not start" >&2
  exit 1
fi

docker create --name mustbreak-run --network mustbreak-public --ip 11.250.0.3 \
  -v "$work:/w" -w /w "$runner" ./mustbreak as --profile profile.yaml \
  --case MB-05,MB-06,MB-07,MB-08,MB-21,MB-22,MB-23 --json >/dev/null
docker network connect --ip 10.250.0.3 mustbreak-private mustbreak-run
docker start -a mustbreak-run >"$work/as.json"

jq -r '.results[] | "\(.id) \(.status)"' "$work/as.json" >"$work/got.txt"
if ! diff -u "$expect" "$work/got.txt"; then
  jq -r '.results[] | select(.status != "skip") | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/as.json"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"

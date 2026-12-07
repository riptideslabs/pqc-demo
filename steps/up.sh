#!/usr/bin/env bash
# Start the app on all three nodes. No policy is applied: act 1 needs none.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"

act "Starting the demo app on A, B and C"

for n in b a c; do
  step "$(node_label "$n"): $(case $n in a) echo 'curl and redis-cli';; b) echo 'httpbin and redis';; c) echo 'curl, an identified httpbin and a plain nginx';; esac)"
  d="$(ndir "$n")"
  # compose reads B's name from .env next to the compose file.
  on "$n" "printf 'B_NAME=%s\n' '$B_NAME' > '$d/app/.env'"
  onrun "$n" "$(rt "$n") compose -f $d/app/compose.$n.yaml up -d --pull missing 2>&1 | grep -vE 'Pulling|Pulled|Waiting|Downloading|Extracting|elapsed|sha256|fetching image|[[:space:]]saved|resolving|level=info' || true"
done

step "Waiting for A to reach B on both legs"
ready=""
for _ in $(seq 30); do
  code="$(http_from a pqc-client "http://$B_NAME:8080/get")"
  if [[ "$code" == 200 ]] && on a "$(rt a) logs --tail 3 pqc-redis-cli 2>&1 | grep -q 'redis OK'"; then
    ready=1
    break
  fi
  sleep 2
done
if [[ -n "$ready" ]]; then
  good "A -> B:8080 HTTP 200, and A's redis-cli writes to B:6379"
else
  warn "a leg did not come up: make logs-a, make logs-b"
fi
[[ "$(http_from c pqc-client "http://$B_NAME:8080/get")" == 200 ]] && good "C -> B:8080 HTTP 200"
[[ "$(http_from a pqc-client "http://$C_NAME:9090/")" == 200 ]] && good "A -> C:9090 (the plain server) HTTP 200"

step "Everything is plaintext right now, and no Riptides policy exists yet"
note "Next: make act1"
printf '\n'

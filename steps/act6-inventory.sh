#!/usr/bin/env bash
# Act 6 — inventory: which connections in the fleet are post-quantum, and
# which are not, from the console.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"

act "Act 6 — inventory: find what is still classical"

cp_has_query connectionKeyExchanges || skip_act \
  "The console has no connectionKeyExchanges query." \
  "The Key Exchange column, filter and API are not on $(cp_url) yet."

step "Every demo connection of the last hour, by key exchange"
from="$(jq -rn 'now - 3600 | todate')"
q='query($f: ConnectionKeyExchangesFilter) { connectionKeyExchanges(filter: $f) { kind group handshakes endpointRole spiffeId peerSpiffeId destinationAddress destinationPort } }'
printf '  %s$ graphql connectionKeyExchanges(from: %s)%s\n' "$DIM" "$from" "$N"
rows="$(gql "$q" "$(jq -nc --arg f "$from" '{f: {from: $f}}')" \
  | jq -r --arg td "spiffe://$TRUST_DOMAIN/" '
      [.data.connectionKeyExchanges[]? | select((.spiffeId // "") | startswith($td + "pqc/"))]
      | sort_by(.kind, .spiffeId)[]
      | [.kind, (.group // "-"), (.handshakes|tostring), .endpointRole,
         (.spiffeId | sub("^spiffe://[^/]+/"; "")),
         ((.peerSpiffeId // "-") | sub("^spiffe://[^/]+/"; "")),
         "\(.destinationAddress):\(.destinationPort)"] | @tsv' 2>/dev/null || true)"
if [[ -z "$rows" ]]; then
  warn "no demo connections in the last hour: run acts 2 and 4 first"
else
  { printf 'KIND\tGROUP\tHANDSHAKES\tROLE\tWORKLOAD\tPEER\tDESTINATION\n'; printf '%s\n' "$rows"; } \
    | column -t -s $'\t' | sed 's/^/    /'
fi
pause

step "What it says"
pq_ab="$(printf '%s\n' "$rows" | awk -F'\t' '$1=="POST_QUANTUM" && $5 ~ /^pqc\/a\// {n++} END {print n+0}')"
cl_cb="$(printf '%s\n' "$rows" | awk -F'\t' '$1=="CLASSICAL" && $5 ~ /^pqc\/c\// {n++} END {print n+0}')"
[[ "$pq_ab" -gt 0 ]] && good "A <-> B: post-quantum ($pq_ab connection rows)"
[[ "$cl_cb" -gt 0 ]] && bad "C <-> B: classical ($cl_cb connection rows): the node to upgrade"
say "In the console: Connections, the Key Exchange column, and its filter set to"
say "Classical. A connection counts as classical if any of its handshakes was."
pause

step "That is act 6"
note "make reset to run again, make down to stop the app"
printf '\n'

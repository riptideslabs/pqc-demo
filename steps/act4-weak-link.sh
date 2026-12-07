#!/usr/bin/env bash
# Act 4 — the weak link: C's Riptides allows only X25519. Its handshakes still
# work, and every one of them is classical, which is exactly what has to be
# found and fixed.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"
source "$DEMO_DIR/lib/kexgroups.sh"

P="$DEMO_DIR/policies"
started="$(now_rfc3339)"

act "Act 4 — the weak link: one node that only does X25519"

[[ -n "$(kex_get c)" ]] || skip_act "C's driver has no kex_groups parameter, so it cannot be made classical." \
  "This act needs a driver with the kex_groups parameter on C."

step "C is a node that never got the post-quantum update"
kex_set c X25519
apply "$P/00-services.yaml"
apply "$P/10-wid-b.yaml"
apply "$P/11-wid-a.yaml"
apply "$P/12-wid-c.yaml"
settle 6
pause

step "C calls B: the ClientHello offers X25519 and nothing else"
cap_start b act4-cb "$C_IP" 8080
code="$(http_from c pqc-client "http://$B_NAME:8080/anything")"
cap_stop b act4-cb
say "C -> B:8080   HTTP $code: it works, which is the problem"
hellos_in b act4-cb 8080
group="$(result_field group "->$B_IP:8080")"
ch_c="$(result_field ch "->$B_IP:8080")"
if [[ -n "$group" && "$group" != - ]]; then
  [[ "$(result_field pq "->$B_IP:8080")" == 0 ]] && bad "classical: $group. A recording of this connection is only as safe as X25519"
fi
# A's hybrid ClientHello from act 2, decoded again for the size comparison.
ch_a="$(on b "test -f '$(ndir b)/captures/act2.pcap' && python3 -I '$(ndir b)/lib/kex-sniff.py' hello '$(ndir b)/captures/act2.pcap' --port 8080 | sed -n 's/^RESULT.* ch=\([0-9]*\).*/\1/p' | head -1" || true)"
if [[ -n "$ch_a" && -n "$ch_c" ]]; then
  say "A's hybrid ClientHello (act 2): $ch_a bytes. C's classical one: ${ch_c%%,*} bytes."
  say "Of the $(( ch_a - ${ch_c%%,*} )) bytes between them, 1184 are the ML-KEM-768 public key."
fi
pause

step "A calls C's identified server: A leads with the hybrid, C asks it to retry"
cap_start c act4-ac "$A_IP" 8080
code="$(http_from a pqc-client "http://$C_NAME:8080/anything")"
cap_stop c act4-ac
say "A -> C:8080   HTTP $code"
hellos_in c act4-ac 8080
if [[ "$(result_field hrr "->$C_IP:8080")" == 1 ]]; then
  say "A offered X25519MLKEM768. C cannot do it, so it answered with a"
  say "HelloRetryRequest for X25519, and A fell back: classical again."
else
  note "no HelloRetryRequest in this capture: the decoder shows what did happen"
fi
pause

step "C's kernel agrees"
conns c "$B_IP" 8080 c "for i in 1 2 3 4 5 6; do $(rt c) exec pqc-client curl -s -o /dev/null http://$B_NAME:8080/delay/1; done"
pause

step "And the console marks these connections Classical"
if cp_has_query connectionKeyExchanges; then
  q='query($f: ConnectionKeyExchangesFilter) { connectionKeyExchanges(filter: $f) { kind group handshakes endpointRole spiffeId destinationAddress destinationPort } }'
  printf '  %s$ graphql connectionKeyExchanges(spiffeId: .../pqc/c/curl)%s\n' "$DIM" "$N"
  for _ in 1 2 3 4 5 6; do
    rows="$(gql "$q" "$(jq -nc --arg s "spiffe://$TRUST_DOMAIN/pqc/c/curl" --arg f "$started" '{f: {spiffeId: $s, from: $f}}')" \
      | jq -r '.data.connectionKeyExchanges[]? | "\(.kind)  \(.group // "-")  \(.handshakes) handshake(s)  \(.endpointRole)  -> \(.destinationAddress):\(.destinationPort)"' 2>/dev/null)"
    [[ -n "$rows" ]] && break
    sleep 10
  done
  if [[ -n "$rows" ]]; then printf '%s\n' "$rows" | sed 's/^/    /'; else note "no rows yet: telemetry reaches the control plane in batches"; fi
  say "In the console: Connections, the Key Exchange column, filtered to Classical."
else
  note "skipped: this console has no Key Exchange view (connectionKeyExchanges)."
fi
pause

step "That is act 4"
say "C stays weak until act 5 makes the rest of the fleet refuse it."
note "C's kex_groups is put back now; act 5 sets it again."
note "Next: make act5"
printf '\n'

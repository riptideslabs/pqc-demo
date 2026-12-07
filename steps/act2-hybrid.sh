#!/usr/bin/env bash
# Act 2 — hybrid by default: mutual identities on A and B, and every
# handshake between them uses X25519MLKEM768 with nothing else configured.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"

P="$DEMO_DIR/policies"
started="$(now_rfc3339)"

act "Act 2 — hybrid post-quantum key exchange, by default"

step "Applying identities: A's two clients, B's two servers, all MUTUAL"
say "Nothing in them mentions key exchange, groups or post-quantum."
apply "$P/00-services.yaml"
apply "$P/10-wid-b.yaml"
apply "$P/11-wid-a.yaml"
settle 6
pause

step "The same capture as act 1, on B's network card"
cap_start b act2 "$A_IP" 8080 6379
http_burst a pqc-client "http://$B_NAME:8080/anything" 4
sleep 3
cap_stop b act2
clean=1
count_in b act2 "$SECRET" 8080 && [[ "$COUNT_HITS" == 0 ]] || clean=0
count_in b act2 "pqc:secret" 6379 && [[ "$COUNT_HITS" == 0 ]] || clean=0
if [[ "$clean" == 1 ]]; then
  good "the same traffic, and not one packet carries the payload in the clear"
else
  warn "a leg carried no packets, or still carries the payload: check the counts above"
fi
pause

step "What the recorder does have: the handshake, decoded"
hellos_in b act2 8080
group="$(result_field group "->$B_IP:8080")"
ch="$(result_field ch "->$B_IP:8080")"
if [[ "$group" == X25519MLKEM768 ]]; then
  good "A and B agreed on X25519MLKEM768 (0x11ec): X25519 and ML-KEM-768 together"
  # The hybrid share is X25519's 32 bytes plus ML-KEM-768's 1184-byte key.
  say "The ClientHello is ${ch%%,*} bytes; with an X25519-only share it would be"
  say "$(( ${ch%%,*} - 1184 )) bytes. The extra ~1.1 KB is the ML-KEM public key. Act 4 shows a"
  say "real classical ClientHello from the weak node to compare."
else
  warn "negotiated ${group:-nothing}, not X25519MLKEM768"
fi
say "A recorder that keeps this pcap has to break X25519 AND ML-KEM-768 to read it."
pause

step "Both kernels say the same, in /proc/riptides/connections"
# One long-lived connection, so both ends can be sampled while it is up.
gen="$(rt a) exec pqc-redis-cli redis-cli -h $B_NAME -r 20 -i 0.5 ping"
conns a "$B_IP" 6379 a "$gen"
conns b "$A_IP" 6379 a "$gen"
note "kex_group is the negotiated group, on the client (A) and the server (B)."
pause

step "And the handshake log the daemons export"
handshake_logs "spiffe://$TRUST_DOMAIN/pqc/a/curl" "$started" 60 || true
if [[ "$HS_HAS_GROUP" == 1 ]]; then
  say "tls.group is in the exported log too, so a handshake that fell back to a"
  say "classical group shows up in telemetry, not only on the node."
fi
pause

step "Nothing in the applications changed"
onrun b "$(rt b) ps --no-trunc --format '{{.Names}}  {{.Image}}  {{.Command}}'"
say "Stock images, started with no TLS flags or certificates: Redis's own TLS is"
say "off, and httpbin listens on plain HTTP. The kernel does the handshake."
pause

step "That is act 2"
say "The released driver does this on every mTLS connection between Riptides nodes."
note "Next: make act3"
printf '\n'

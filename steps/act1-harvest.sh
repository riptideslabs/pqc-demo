#!/usr/bin/env bash
# Act 1 — harvest now: with no policy, what a recorder on the network keeps.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"

act "Act 1 — harvest now: what crosses the network today"

step "Starting from nothing"
if purge_policy; then settle 6; fi

step "A calls B across the network, and B's network card records it all"
say "A's curl sends a request with an account header to B's httpbin, and A's"
say "redis-cli writes pqc:secret to B's Redis, as it does every few seconds."
cap_start b act1 "$A_IP" 8080 6379
http_burst a pqc-client "http://$B_NAME:8080/anything" 4
sleep 3
cap_stop b act1
pause

step "Count the packets that carry the payload in the clear"
count_in b act1 "$SECRET" 8080 || true
(( COUNT_TOTAL > 0 )) || warn "no HTTP traffic from A in the capture: is the app up? (make up)"
count_in b act1 "pqc:secret" 6379 || true
(( COUNT_TOTAL > 0 )) || warn "no Redis traffic from A in the capture: is A's redis-cli loop running? (make logs-a, make reset)"
say "Anyone on the path can store this today. Nothing about it needs breaking."
pause

step "And there is no handshake in it to break"
hellos_in b act1
say "The capture is $(on b "du -h '$(ndir b)/captures/act1.pcap' | cut -f1") on B, in captures/act1.pcap."
say "Encrypt this with a classical key exchange and the recording waits for a"
say "quantum computer instead: record now, decrypt later. Act 2 closes that."
pause

step "That is act 1"
note "Next: make act2"
printf '\n'

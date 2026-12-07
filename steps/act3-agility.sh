#!/usr/bin/env bash
# Act 3 — agility: change B's key exchange groups while it runs. The next
# handshake uses ML-KEM-1024, with nothing restarted.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"
source "$DEMO_DIR/lib/kexgroups.sh"

P="$DEMO_DIR/policies"
# ML-KEM-1024 first, and the two ML-KEM-768 hybrids left out: B accepts the
# first key share a client sends if it allows that group, so while B still
# allowed X25519MLKEM768, A's share for it would win whatever B's order. The
# classical groups stay, for peers that have no hybrid at all.
AGILITY_GROUPS="${AGILITY_GROUPS:-SECP384R1MLKEM1024,X25519,SECP256R1,SECP384R1}"

act "Act 3 — crypto agility: a new key exchange, live"

before="$(kex_get b)"
[[ -n "$before" ]] || skip_act "B's driver has no kex_groups parameter." \
  "Changing the groups at runtime needs a driver with the kex_groups parameter." \
  "On this driver the list is fixed, X25519MLKEM768 first."

step "B's key exchange groups, as its driver has them now"
onrun b "cat $KEX_PARAM"
say "An ordered list, read by every new handshake. Writable by root, at runtime."
apply "$P/00-services.yaml" >/dev/null
apply "$P/10-wid-b.yaml" >/dev/null
apply "$P/11-wid-a.yaml" >/dev/null
note "(act 2's identities re-applied, in case this act runs on its own)"
pause

step "Change it while everything runs: ML-KEM-1024 first"
daemon_since="$(on b 'systemctl show -p ActiveEnterTimestamp --value riptides')"
app_since="$(on b "$(rt b) inspect -f '{{.State.StartedAt}}' pqc-httpbin")"
kex_set b "$AGILITY_GROUPS"
onrun b "cat $KEX_PARAM"
pause

step "The next handshake from A, captured on B"
cap_start b act3 "$A_IP" 8080
code="$(http_from a pqc-client "http://$B_NAME:8080/anything")"
cap_stop b act3
say "A -> B:8080   HTTP $code"
hellos_in b act3 8080
group="$(result_field group "->$B_IP:8080")"
hrr="$(result_field hrr "->$B_IP:8080")"
ch="$(result_field ch "->$B_IP:8080")"
segs="$(result_field ch_segments "->$B_IP:8080")"
if [[ "$group" == SECP384R1MLKEM1024 ]]; then
  good "negotiated SECP384R1MLKEM1024 (0x11ed): P-384 and ML-KEM-1024"
  if [[ "$hrr" == 1 ]]; then
    say "A still led with an X25519MLKEM768 share, from its own list. B no longer"
    say "takes that group, so it asked for ML-KEM-1024 with a HelloRetryRequest,"
    say "and A's second ClientHello carried the bigger share."
  fi
  last_ch="${ch##*,}"; last_segs="${segs##*,}"
  if [[ "$last_segs" =~ ^[0-9]+$ ]] && (( last_segs > 1 )); then
    say "That ClientHello is $last_ch bytes: ML-KEM-1024's public key is 1568 bytes,"
    say "so it needs $last_segs TCP segments where X25519MLKEM768's fit in one."
  else
    say "That ClientHello is $last_ch bytes: ML-KEM-1024's public key is 1568 bytes."
    say "This network's MSS ($(result_field mss "->$B_IP:8080")) still fits it in one segment; at the"
    say "usual 1448 it takes two."
  fi
else
  warn "negotiated ${group:-nothing}, not SECP384R1MLKEM1024"
fi
pause

step "Nothing restarted"
say "riptides daemon active since   $daemon_since"
say "                         now   $(on b 'systemctl show -p ActiveEnterTimestamp --value riptides')"
say "pqc-httpbin started            $app_since"
say "                         now   $(on b "$(rt b) inspect -f '{{.State.StartedAt}}' pqc-httpbin")"
say "No module reload, no daemon restart, no new certificates. The next handshake"
say "simply read a different list."
pause

step "Put B's list back"
kex_restore
onrun b "cat $KEX_PARAM"
[[ "$(kex_get b)" == "$before" ]] && good "B is back to its original list"
pause

step "That is act 3"
note "Next: make act4"
printf '\n'

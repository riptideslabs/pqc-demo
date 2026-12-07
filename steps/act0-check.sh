#!/usr/bin/env bash
# Act 0 — check: three joined nodes, what each driver can do, and that they
# reach each other across the network.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"

act "Act 0 — three nodes, one trust domain"

step "Each node: Riptides, its versions, and what its driver can do"
for n in "${NODES[@]}"; do
  U="$(_upper "$n")"
  wid_v="${U}_DAEMON_WID"
  say "${B}$(node_label "$n")${N}"
  on "$n" '
    printf "  daemon   %s\n" "$(riptides --version 2>/dev/null | head -1)"
    printf "  driver   %s\n" "$(cat /sys/module/riptides/version 2>/dev/null || modinfo -F version riptides 2>/dev/null || echo unknown)"
    printf "  health   %s\n" "$(cat /sys/module/riptides/health)"
    printf "  kernel   %s\n" "$(uname -r)"
    if [ -r /sys/module/riptides/features ]; then
      printf "  features %s\n" "$(tr "\n" " " < /sys/module/riptides/features)"
    else
      printf "  features (absent: this driver predates /sys/module/riptides/features)\n"
    fi
    if [ -r /sys/module/riptides/parameters/kex_groups ]; then
      printf "  kex_groups %s\n" "$(cat /sys/module/riptides/parameters/kex_groups)"
    else
      printf "  kex_groups (absent: a fixed list, X25519MLKEM768 first)\n"
    fi' 2>&1 | sed 's/^/  /'
  say "  daemon workload ID  ${!wid_v}"
done
pause

step "One trust domain, and each daemon's own workload ID"
say "trust domain  $TRUST_DOMAIN"
say "Every identity in this demo is scoped to one of these daemons, so the same"
say "binary on another node (C runs go-httpbin too) does not pick it up:"
for n in "${NODES[@]}"; do
  wid_v="$(_upper "$n")_DAEMON_WID"
  say "  $(_upper "$n")  ${!wid_v}"
done
pause

step "The nodes reach each other over the network, not loopback"
for n in "${NODES[@]}"; do
  for p in "${NODES[@]}"; do
    [[ "$n" == "$p" ]] && continue
    name_v="$(_upper "$p")_NAME"; ip_v="$(_upper "$p")_IP"
    out="$(on "$n" "getent hosts '${!name_v}' | awk '{print \$1}' | head -1; ip -o route get '${!ip_v}' | sed -n 's/.* dev \([^ ]*\).*/\1/p'; ping -c1 -W2 '${!ip_v}' >/dev/null 2>&1 && echo up || echo down" 2>/dev/null | tr '\n' ' ')"
    read -r resolved dev state <<<"$out"
    if [[ "$state" == up ]]; then
      good "$(_upper "$n") -> $(_upper "$p")  ${!name_v} resolves to ${resolved:-?}, via ${dev:-?}, answers"
    else
      bad "$(_upper "$n") -> $(_upper "$p")  ${!name_v} (${!ip_v}) does not answer a ping"
    fi
  done
done
note "Acts 1-6 capture on these interfaces: what a recorder on the network sees."
pause

step "What each act needs, and whether this setup has it"
kex_b="$(node_kex_groups b)"; kex_c="$(node_kex_groups c)"
if [[ -n "$kex_b" && -n "$kex_c" ]]; then
  good "acts 3-4: kex_groups is writable on B and C"
else
  warn "acts 3-4 will skip: kex_groups is absent on $([[ -z "$kex_b" ]] && printf 'B ')$([[ -z "$kex_c" ]] && printf 'C ')(needs a driver with runtime kex_groups)"
fi
if ! node_has_feature a require_post_quantum || ! node_has_feature b require_post_quantum; then
  warn "act 5 will skip: the drivers on A and B do not enforce requirePostQuantum"
elif ! node_daemon_has_pq a || ! node_daemon_has_pq b; then
  warn "act 5 will skip: the daemons on A and B do not pass requirePostQuantum on"
elif ! cp_accepts "$DEMO_DIR/policies/50-wid-b-httpbin-pq.yaml"; then
  warn "act 5 will skip: the control plane does not accept requirePostQuantum"
else
  good "act 5: drivers enforce requirePostQuantum and the control plane accepts it"
fi
if cp_has_query connectionKeyExchanges; then
  good "acts 4 and 6: the console has the connectionKeyExchanges query"
else
  warn "act 6 and act 4's console view will skip: the console has no Key Exchange view (connectionKeyExchanges)"
fi

step "That is act 0"
note "Next: make up, then make act1"
printf '\n'

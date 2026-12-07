#!/usr/bin/env bash
# Delete the demo policy, put every node's kex_groups back, and restart the
# app clean, ready to run the acts again. Riptides itself is left alone.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/kexgroups.sh"

act "Resetting the demo"

step "Demo policy"
purge_policy || true

step "kex_groups, from the copies the acts saved"
for n in "${NODES[@]}"; do kex_restore_node "$n"; done
note "a node with no saved copy was never changed"

if [[ "${1:-}" != --down ]]; then
  source "$DEMO_DIR/lib/preflight.sh"
  step "Restarting the app"
  for n in b a c; do
    d="$(ndir "$n")"
    on "$n" "$(rt "$n") compose -f $d/app/compose.$n.yaml up -d --force-recreate >/dev/null 2>&1" \
      && good "$(node_label "$n")" || warn "$(node_label "$n"): compose up failed"
  done
  note "Next: make act1"
else
  step "Removing the app"
  for n in a b c; do
    on "$n" "d='$(node_dir "$n")'; for rt in 'sudo nerdctl' 'sudo docker'; do \$rt compose version >/dev/null 2>&1 && \$rt compose -f \$d/app/compose.$n.yaml down >/dev/null 2>&1 && break; done; true" \
      && good "$(node_label "$n")"
  done
fi
printf '\n'

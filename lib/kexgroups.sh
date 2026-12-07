#!/usr/bin/env bash
# Read, change and put back a node's kex_groups: the ordered list of TLS key
# exchange groups its Riptides driver offers and accepts on new handshakes.
# Sourced after lib/demo.sh.
#
#   kex_get <node>           the current list, empty on a driver without it
#   kex_set <node> <list>    write a new list; the first write per node saves
#                            the old one, on the node and here
#   kex_restore              put every saved list back (also run on exit)
#
# The parameter is runtime-writable (root only): a new list applies to the
# next handshake, with no restart and no reload. The saved copy on the node
# (captures/kex_groups.saved) lets `make reset` restore it even if the act
# that changed it was killed before its trap ran.

KEX_PARAM=/sys/module/riptides/parameters/kex_groups
_KEX_TOUCHED=""

kex_get() { on "$1" "cat $KEX_PARAM 2>/dev/null" || true; }

kex_set() {
  local node="$1" list="$2" saved
  saved="$(node_dir "$node")/captures/kex_groups.saved"
  if [[ " $_KEX_TOUCHED " != *" $node "* ]]; then
    # Keep the first saved value: an earlier, interrupted run's file holds the
    # real original, and the live value may still be that run's change.
    on "$node" "test -s '$saved' || cat $KEX_PARAM > '$saved'"
    _KEX_TOUCHED="$_KEX_TOUCHED $node"
    trap kex_restore EXIT
    trap 'exit 130' INT TERM
  fi
  printf '  %s[%s] $ echo %s | sudo tee %s%s\n' "$DIM" "$(_upper "$node")" "$list" "$KEX_PARAM" "$N"
  on "$node" "echo '$list' | sudo tee $KEX_PARAM >/dev/null" 2>&1 | sed 's/^/    /'
}

# Restore one node from the copy saved on it; quiet when there is none.
kex_restore_node() {
  local node="$1" saved
  saved="$(node_dir "$node")/captures/kex_groups.saved"
  on "$node" "if test -s '$saved'; then sudo tee $KEX_PARAM < '$saved' >/dev/null && rm -f '$saved' && echo \"kex_groups restored: \$(cat $KEX_PARAM)\"; fi" 2>&1 \
    | sed "s/^/  [$(_upper "$node")] /"
}

kex_restore() {
  local n
  for n in $_KEX_TOUCHED; do kex_restore_node "$n"; done
  _KEX_TOUCHED=""
}

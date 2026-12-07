#!/usr/bin/env bash
# Act 5 — enforcement: requirePostQuantum turns "the weak link still works"
# into "the weak link is refused", on the server, on the client, and with a
# per-destination exception.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"
source "$DEMO_DIR/lib/preflight.sh"
source "$DEMO_DIR/lib/kexgroups.sh"

P="$DEMO_DIR/policies"

act "Act 5 — enforcement: require post-quantum, refuse the rest"

for n in a b; do
  node_has_feature "$n" require_post_quantum || skip_act \
    "$(_upper "$n")'s driver does not list require_post_quantum in /sys/module/riptides/features." \
    "Enforcement needs drivers that support requirePostQuantum."
done
for n in a b; do
  node_daemon_has_pq "$n" || skip_act \
    "$(_upper "$n")'s daemon does not know requirePostQuantum, so it would not pass it to the driver." \
    "Enforcement needs daemons that know requirePostQuantum."
done
[[ -n "$(kex_get c)" ]] || skip_act "C's driver has no kex_groups parameter, so it cannot play the weak link." \
  "This act needs a driver with the kex_groups parameter on C."
cp_accepts "$P/50-wid-b-httpbin-pq.yaml" || skip_act \
  "The control plane rejects requirePostQuantum on a WorkloadIdentity." \
  "It needs a control plane that accepts it; $(cp_url) does not yet."

step "Where act 4 left things: C is classical, and B still serves it"
kex_set c X25519
apply "$P/00-services.yaml" >/dev/null
apply "$P/10-wid-b.yaml"
apply "$P/11-wid-a.yaml"
apply "$P/12-wid-c.yaml" >/dev/null
settle 6
say "  A -> B:8080   HTTP $(http_from a pqc-client "http://$B_NAME:8080/get")"
say "  C -> B:8080   HTTP $(http_from c pqc-client "http://$B_NAME:8080/get")   (classical)"
pause

step "B's httpbin requires post-quantum"
say "One field on B's identity: connection.tls.requirePostQuantum: true"
mark="$(klog_mark b)"
apply "$P/50-wid-b-httpbin-pq.yaml"
settle 6
code_a="$(http_from a pqc-client "http://$B_NAME:8080/get")"
code_c="$(http_from c pqc-client "http://$B_NAME:8080/get")"
say "  A -> B:8080   HTTP $code_a"
say "  C -> B:8080   HTTP $code_c"
[[ "$code_a" == 200 ]] && good "A, which does the hybrid, carries on"
[[ "$code_c" != 200 ]] && bad "C is refused"
say "B's kernel log says why:"
klog_since b "$mark" 'post_quantum_required' 2 | sed 's/^/    /'
pause

step "The client side: A requires it too, toward everything"
say "Without the requirement, A reaches C's plain server (no Riptides policy on"
say "it at all) in plaintext:"
say "  A -> C:9090   HTTP $(http_from a pqc-client "http://$C_NAME:9090/")"
mark="$(klog_mark a)"
apply "$P/51-wid-a-curl-pq.yaml"
settle 6
code_plain="$(http_from a pqc-client "http://$C_NAME:9090/")"
say "  A -> C:9090   HTTP $code_plain"
[[ "$code_plain" != 200 ]] && bad "refused: a peer without Riptides cannot do a hybrid key exchange"
say "  A -> B:8080   HTTP $(http_from a pqc-client "http://$B_NAME:8080/get")"
say "A's kernel log:"
klog_since a "$mark" 'post_quantum_required' 2 | sed 's/^/    /'
pause

step "One exception, per destination"
say "An egress rule for C's plain server with requirePostQuantum: false. A rule's"
say "false is an exception; a rule that leaves it unset inherits the identity's."
apply "$P/52-wid-a-curl-pq-exception.yaml"
settle 6
code_plain="$(http_from a pqc-client "http://$C_NAME:9090/")"
say "  A -> C:9090   HTTP $code_plain   (the exception)"
say "  A -> B:8080   HTTP $(http_from a pqc-client "http://$B_NAME:8080/get")   (still post-quantum)"
[[ "$code_plain" == 200 ]] && good "only that destination is exempt"
pause

step "The same switches, in the console"
say "Open $(cp_url), Identities, pqc-a-curl, Edit:"
say "  - the identity's \"Require post-quantum\" switch is on;"
say "  - its egress rule for app=pqc-c-plain has the select on \"Not required\""
say "    (the choices are Inherit, Required and Not required)."
say "Change either there, save, and the YAML follows:"
if [[ -z "${DEMO_NOPAUSE:-}" ]]; then
  pause
  ctl get wid pqc-a-curl -n riptides-system -o json \
    | jq '{identity: .spec.connection.tls.requirePostQuantum, rules: [.spec.egress[]? | {selectors, requirePostQuantum: .connection.tls.requirePostQuantum}]}' \
    | sed 's/^/    /'
else
  note "(skipped in a DEMO_NOPAUSE run: it waits for you to edit in the console)"
fi
pause

step "That is act 5"
say "Policy that says \"post-quantum or nothing\", enforced in the kernel on both"
say "ends, with exceptions as explicit as the rule."
note "C's kex_groups is put back now. Next: make act6"
printf '\n'

#!/usr/bin/env bash
# Join the three nodes to the control plane riptides-cli points at, each with
# its own single-use join token. A node that is already joined is left alone.
#
# What it creates on the control plane: a JoinToken Verifier named jointoken
# (only if there is none) and one JoinToken per node, which the control plane
# deletes the moment the daemon uses it. The token travels to the node over
# ssh on stdin and is not written to disk on the laptop.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"

INSTALLER="${INSTALLER:-https://docs.riptides.io/install.sh}"

act "Joining the nodes to $(cp_url)"

# A call refreshes an expired access token by itself; only a failed one counts.
if ! ctl get verifiers -n riptides-system >/dev/null 2>&1; then
  bad "$CTL_BIN cannot reach the control plane, or its login has expired: run $CTL_BIN context status"
  exit 1
fi

step "A JoinToken verifier"
if ctl get verifiers -n riptides-system -o json 2>/dev/null | jq -e '.items[] | select(.spec.joinToken != null)' >/dev/null; then
  good "one exists already"
else
  ctl apply -f - <<'EOF' 2>&1 | sed 's/^/    /'
apiVersion: auth.riptides.io/v1alpha1
kind: Verifier
metadata:
  name: jointoken
  namespace: riptides-system
spec:
  joinToken: {}
EOF
fi

for n in "${NODES[@]}"; do
  step "$(node_label "$n")"
  node_ready "$n" || { bad "not reachable"; exit 1; }
  if [[ "$(on "$n" 'cat /sys/module/riptides/health 2>/dev/null; systemctl is-active riptides 2>/dev/null' | tr '\n' ' ')" == OK*active* ]]; then
    good "already joined: $(on "$n" 'riptides --version 2>/dev/null | head -1')"
    continue
  fi
  token="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  name="pqc-join-$n-$(date +%s)"
  ctl apply -f - <<EOF 2>&1 | sed 's/^/    /'
apiVersion: auth.riptides.io/v1alpha1
kind: JoinToken
metadata:
  name: $name
  namespace: riptides-system
spec:
  token: "$token"
EOF
  say "installing with the docs one-liner and join token $name"
  printf '%s' "$token" | on "$n" "tok=\$(cat); curl -fsSL '$INSTALLER' | sudo bash -s -- \
      --controlplane-url '$(cp_url)' --join-token \"\$tok\" --wait-ready" 2>&1 \
    | grep -E 'Daemon version|Driver|Kernel|ready|Ready|ERROR|Error|error|✓|✗' | sed 's/^/    /' || true
  if [[ "$(on "$n" 'cat /sys/module/riptides/health 2>/dev/null')" == OK* ]]; then
    good "joined"
  else
    bad "not healthy after install. The driver loader says:"
    on "$n" 'sudo journalctl -u riptides-driver-loader -n 30 --no-pager -o cat' 2>/dev/null \
      | grep -iE 'refused|fail|error|not found|not valid' | tail -4 | sed 's/^/    /' || true
    ctl delete jointoken "$name" -n riptides-system >/dev/null 2>&1 \
      && note "deleted the unused join token $name"
    exit 1
  fi
done

step "Next"
note "make check"
printf '\n'

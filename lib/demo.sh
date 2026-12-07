#!/usr/bin/env bash
# Step runner and evidence helpers. Everything is driven from your laptop:
# policy applies run here with riptides-cli, and anything that has to see a
# kernel module, a container or the wire runs on a node through on().
#
# Set DEMO_NOPAUSE=1 to run an act end to end without waiting for a keypress.

set -euo pipefail

DEMO_DIR="${DEMO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# shellcheck source=lib/nodes.sh
source "$DEMO_DIR/lib/nodes.sh"
export CTL_BIN="${CTL_BIN:-riptides-cli}"

B=$'\033[1m'; DIM=$'\033[2m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; C=$'\033[36m'; N=$'\033[0m'

act() {
  printf '\n%s╭─────────────────────────────────────────────────────────────────────╮%s\n' "$C" "$N"
  printf '%s│%s %-67s %s│%s\n' "$C" "$B" "$1" "$C" "$N"
  printf '%s╰─────────────────────────────────────────────────────────────────────╯%s\n' "$C" "$N"
}

step() { printf '\n%s▸ %s%s\n' "$B" "$1" "$N"; }
say()  { printf '  %s\n' "$1"; }
note() { printf '  %s%s%s\n' "$DIM" "$1" "$N"; }
good() { printf '  %s✓ %s%s\n' "$G" "$1" "$N"; }
bad()  { printf '  %s✗ %s%s\n' "$R" "$1" "$N"; }
warn() { printf '  %s! %s%s\n' "$Y" "$1" "$N"; }

pause() {
  [[ -n "${DEMO_NOPAUSE:-}" ]] && return 0
  printf '\n  %s[enter]%s' "$DIM" "$N"
  read -r _ || true
  printf '\n'
}

# The act cannot run on what is installed. Say why and what it needs, then end
# the act successfully: a skipped act is not a failed one.
skip_act() {
  printf '\n  %s⤼ skipped:%s %s\n' "$Y" "$N" "$1"
  shift
  local l
  for l in "$@"; do note "$l"; done
  printf '\n'
  exit 0
}

# ── running things ──────────────────────────────────────────────────────────
# On a node, shown on screen. Append `|| true` inside CMD for steps that are
# expected to fail, or set -e ends the act.
onrun() {
  printf '  %s[%s] $ %s%s\n' "$DIM" "$(_upper "$1")" "$2" "$N"
  on "$1" "$2" 2>&1 | sed 's/^/    /'
}

# The demo directory on each node, for strings that run there.
ndir() { node_dir "$1"; }

ctl() { "$CTL_BIN" ctl "$@"; }

# Container runtime per node, resolved by preflight (RT_A, RT_B, RT_C).
rt() { local v; v="RT_$(_upper "$1")"; printf '%s' "${!v:-sudo nerdctl}"; }

# ── policy ──────────────────────────────────────────────────────────────────
# Manifests are templates. Only these variables are substituted, so a literal
# $ anywhere else in a manifest survives.
POLICY_VARS='${TRUST_DOMAIN} ${A_DAEMON_WID} ${B_DAEMON_WID} ${C_DAEMON_WID} ${A_NAME} ${B_NAME} ${C_NAME} ${A_IP} ${B_IP} ${C_IP}'

render() { envsubst "$POLICY_VARS" < "$1"; }

apply() {
  local f="$1"
  printf '  %s$ envsubst < %s | %s ctl apply -f -%s\n' "$DIM" "${f#"$DEMO_DIR"/}" "$CTL_BIN" "$N"
  render "$f" | ctl apply -f - 2>&1 | sed 's/^/    /'
}

delete() {
  render "$1" | ctl delete --ignore-not-found -f - 2>&1 | sed 's/^/    /' || true
}

# Every demo object is named pqc-*, so a reset can find what an earlier run
# left behind even if the manifests changed since.
purge_policy() {
  local kind names removed=""
  for kind in wid svc; do
    names="$(ctl get "$kind" -n riptides-system -o name 2>/dev/null | grep -E '/pqc-' || true)"
    [[ -n "$names" ]] || continue
    # shellcheck disable=SC2086
    ctl delete -n riptides-system --ignore-not-found $names 2>&1 | sed 's/^/    /'
    removed=1
  done
  [[ -n "$removed" ]] || note "no demo policy on the control plane"
  [[ -n "$removed" ]]
}

# Policy distribution is a stream: it lands in well under a second, but a
# client only notices on its next connection.
settle() {
  local secs="${1:-5}"
  printf '  %s… waiting %ss for the change to reach the kernels%s\n' "$DIM" "$secs" "$N"
  sleep "$secs"
}

# ── traffic ─────────────────────────────────────────────────────────────────
# One request from A's client container to B's httpbin. The header is the
# secret a recorder is after: httpbin echoes it back, so it crosses both ways.
SECRET='harvest-now-decrypt-later'
http_from() {   # http_from <node> <container> <url>
  on "$1" "$(rt "$1") exec $2 curl -sS -m 8 -o /dev/null -w '%{http_code}' -H 'X-Account: $SECRET' '$3' 2>/dev/null || true"
}

# n requests, one a second, from a node's client container; quiet.
http_burst() {  # http_burst <node> <container> <url> [n]
  local n="${4:-4}"
  on "$1" "for i in \$(seq $n); do $(rt "$1") exec $2 curl -sS -m 8 -o /dev/null -H 'X-Account: $SECRET' '$3' >/dev/null 2>&1; sleep 1; done" || true
}

# ── capture ─────────────────────────────────────────────────────────────────
# Capture on a node's real network card, for traffic to or from one peer.
#   cap_start <node> <name> <peer-ip> <port> [port...]
cap_start() {
  local node="$1" name="$2" peer="$3"; shift 3
  on "$node" "bash '$(ndir "$node")/lib/node-capture.sh' start '$name' '$peer' $*" | sed 's/^/    /'
}

cap_stop() {    # cap_stop <node> <name>
  on "$1" "bash '$(ndir "$1")/lib/node-capture.sh' stop '$2'" | sed 's/^/    /'
}

# Count packets in a capture that carry TEXT in the clear, into COUNT_TOTAL
# and COUNT_HITS. Fails when the capture holds no packets at all, which is not
# a measurement and must not read as "encrypted".
COUNT_TOTAL=0; COUNT_HITS=0
count_in() {    # count_in <node> <name> <text> [port]
  local out
  printf '  %s[%s] $ kex-sniff.py count %s.pcap "%s"%s\n' "$DIM" "$(_upper "$1")" "$2" "$3" "$N"
  out="$(on "$1" "python3 -I '$(ndir "$1")/lib/kex-sniff.py' count '$(ndir "$1")/captures/$2.pcap' '$3' ${4:+--port $4}" 2>&1 || true)"
  printf '%s\n' "$out" | sed 's/^/    /'
  COUNT_TOTAL="$(printf '%s\n' "$out" | sed -n 's/^packets with payload: *\([0-9]*\).*/\1/p')"
  COUNT_HITS="$(printf '%s\n' "$out" | sed -n 's/^packets with payload:.*: \([0-9]*\)$/\1/p')"
  COUNT_TOTAL="${COUNT_TOTAL:-0}"; COUNT_HITS="${COUNT_HITS:-0}"
  [[ "$COUNT_TOTAL" -gt 0 ]]
}

# Decode the TLS hellos in a capture. Prints the decoder's report and leaves
# its RESULT lines in $HELLO_RESULTS for the act to check.
HELLO_RESULTS=""
hellos_in() {   # hellos_in <node> <name> [port]
  local out
  printf '  %s[%s] $ kex-sniff.py hello %s.pcap%s%s\n' "$DIM" "$(_upper "$1")" "$2" "${3:+ --port $3}" "$N"
  out="$(on "$1" "python3 -I '$(ndir "$1")/lib/kex-sniff.py' hello '$(ndir "$1")/captures/$2.pcap' ${3:+--port $3}" 2>&1 || true)"
  printf '%s\n' "$out" | grep -v '^RESULT ' | sed 's/^/    /'
  HELLO_RESULTS="$(printf '%s\n' "$out" | grep '^RESULT ' || true)"
}

# A field of the first RESULT line that matches a filter, e.g.
#   result_field group "->$B_IP:8080"
result_field() {
  printf '%s\n' "$HELLO_RESULTS" | grep -F -- "${2:-RESULT}" | head -1 \
    | tr ' ' '\n' | sed -n "s/^$1=//p"
}

# ── the kernel's own view ───────────────────────────────────────────────────
# Live connections to or from a peer in /proc/riptides/connections, polled
# while a generator runs, because the file lists live sockets only.
#   conns <node> <peer-ip> <port> [generator-node generator-cmd]
conns() {
  local node="$1" peer="$2" port="$3" gnode="${4:-}" gcmd="${5:-}" gpid=""
  printf '  %s[%s] $ cat /proc/riptides/connections | jq   (peer %s, port %s)%s\n' \
    "$DIM" "$(_upper "$node")" "$peer" "$port" "$N"
  if [[ -n "$gnode" ]]; then
    on "$gnode" "$gcmd" >/dev/null 2>&1 &
    gpid=$!
  fi
  on "$node" "bash '$(ndir "$node")/lib/node-conns.sh' '$peer' '$port'" 2>&1 | sed 's/^/    /' || true
  if [[ -n "$gpid" ]]; then kill "$gpid" 2>/dev/null || true; wait "$gpid" 2>/dev/null || true; fi
}

# The kernel log since a mark (epoch seconds on the node).
klog_mark() { on "$1" 'date +%s'; }
klog_since() {  # klog_since <node> <mark> <pattern> [lines]
  on "$1" "sudo journalctl -k --since @$2 --no-pager -o short-monotonic 2>/dev/null | grep -E '$3' | tail -${4:-3}" || true
}

# ── control plane API ───────────────────────────────────────────────────────
# The console's GraphQL API, authenticated with riptides-cli's own login. The
# token is read from the CLI's context directory and never printed.
CP_URL="${CP_URL:-}"
cp_url() {
  [[ -n "$CP_URL" ]] || CP_URL="$("$CTL_BIN" context status 2>&1 | sed -n 's/^Server: *//p')"
  printf '%s' "$CP_URL"
}

gql() {         # gql <query> [variables-json]
  local ctxname tokfile body
  ctxname="$("$CTL_BIN" context status 2>&1 | sed -n 's/^Context: *//p')"
  tokfile="$HOME/.riptides/contexts/$ctxname/oidc-token.json"
  # Any ctl call refreshes the CLI's token when it has expired.
  "$CTL_BIN" ctl get verifiers -n riptides-system >/dev/null 2>&1 || true
  [[ -r "$tokfile" ]] || { echo '{"errors":[{"message":"no riptides-cli login"}]}'; return 0; }
  local vars="${2:-}"
  [[ -n "$vars" ]] || vars='{}'
  body="$(jq -n --arg q "$1" --argjson v "$vars" '{query:$q, variables:$v}')"
  jq -r '"Authorization: Bearer " + .id_token' "$tokfile" \
    | curl -sS -m 30 -H @- -H 'Content-Type: application/json' \
        --data-binary "$body" "$(cp_url)/graphql" 2>/dev/null \
    || echo '{"errors":[{"message":"control plane unreachable"}]}'
}

# Does the console's API know a query (or type)?
cp_has_query() {
  gql '{ __schema { queryType { fields { name } } } }' \
    | jq -e --arg n "$1" '.data.__schema.queryType.fields[]? | select(.name == $n)' >/dev/null 2>&1
}

# Does the control plane's WorkloadIdentity CRD know a field? A server-side dry
# run fails on an unknown field, which is the same check the real apply makes.
cp_accepts() {  # cp_accepts <manifest>
  render "$1" | ctl apply --dry-run=server -f - >/dev/null 2>&1
}

# ── what a node can do ──────────────────────────────────────────────────────
node_kex_groups() { on "$1" 'cat /sys/module/riptides/parameters/kex_groups 2>/dev/null' || true; }
node_has_feature() { on "$1" "grep -qx '$2' /sys/module/riptides/features 2>/dev/null"; }
# Whether a node's daemon knows requirePostQuantum, so that it
# passes it on to the driver. The daemon has no features file; its binary
# carries the field's protobuf JSON name when it was built with it.
node_daemon_has_pq() { on "$1" 'grep -qaF json=requirePostQuantum "$(command -v riptides)"' 2>/dev/null; }

node_version() { on "$1" "cat /sys/module/riptides/version 2>/dev/null || modinfo -F version riptides 2>/dev/null" || true; }

# riptides.tls.handshake logs for a workload since a time, from the control
# plane, where the daemon exports them. Polls, because telemetry is batched.
#   handshake_logs <spiffe-id> <from-rfc3339> [seconds]
# HS_HAS_GROUP is read by the acts after handshake_logs.
# shellcheck disable=SC2034
HS_HAS_GROUP=0
# shellcheck disable=SC2034
handshake_logs() {
  local sid="$1" from="$2" budget="${3:-60}" waited=0 out
  local q='query($f: ConnectionEventsFilter) { connectionEvents(filter: $f) { timestamp eventType attributes } }'
  printf '  %s$ graphql connectionEvents(spiffeId: %s)  | riptides.tls.handshake%s\n' "$DIM" "$sid" "$N"
  while :; do
    out="$(gql "$q" "$(jq -nc --arg s "$sid" --arg f "$from" '{f: {spiffeId: $s, from: $f}}')" \
      | jq -r '.data.connectionEvents[]?[]?
               | select(.eventType == "riptides.tls.handshake")
               | "\(.timestamp[0:19])Z  \(.attributes.direction)  peer=\(.attributes.peer_spiffe_id // "-")  tls.version=\(.attributes["tls.version"])  tls.group=\(.attributes["tls.group"] // "-")"' 2>/dev/null \
      | sort | tail -3)"
    if [[ -n "$out" ]]; then
      printf '%s\n' "$out" | sed 's/^/    /'
      if [[ "$out" == *"tls.group=-"* ]]; then
        HS_HAS_GROUP=0
        note "no tls.group: this node's driver is older than the field"
      else
        HS_HAS_GROUP=1
      fi
      return 0
    fi
    if (( waited >= budget )); then
      note "no handshake log for $sid yet: telemetry reaches the control plane in batches"
      return 1
    fi
    sleep 10
    waited=$((waited + 10))
  done
}

now_rfc3339() { date -u +%Y-%m-%dT%H:%M:%SZ; }

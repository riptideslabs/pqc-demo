#!/usr/bin/env bash
# Runs on a node. Samples /proc/riptides/connections until a connection with a
# given peer on a given port is live, and prints the fields that matter here.
#
#   node-conns.sh <peer-ip> <port>
#
# The proc file lists live sockets only and the demo's connections are short,
# so this polls (for up to 15s) rather than reading once.
set -uo pipefail

peer="${1:?peer ip}"
port="${2:?port}"

filter='
  select((.src == $peer or .dst == $peer)
         and ((.dst_port|tostring) == $port or (.src_port|tostring) == $port))
  | {dir: .direction, src: "\(.src):\(.src_port)", dst: "\(.dst):\(.dst_port)",
     mtls: .mtls_version, kex_group, spiffe_id, peer_spiffe_id}'

for _ in $(seq 60); do
  out="$(sudo cat /proc/riptides/connections 2>/dev/null | jq -c --arg peer "$peer" --arg port "$port" "$filter" 2>/dev/null)"
  if [[ -n "$out" ]]; then
    # One line per connection; the same socket can show up while it closes.
    printf '%s\n' "$out" | sort -u
    exit 0
  fi
  sleep 0.25
done
echo "(no live connection with $peer on port $port in 15s)"

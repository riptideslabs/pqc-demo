#!/usr/bin/env bash
# Runs on a node. Records what a passive observer on the network would: every
# packet between this node and one peer, on the card the traffic really uses.
#
#   node-capture.sh start <name> <peer-ip> <port> [port...]
#   node-capture.sh stop  <name>
#
# Writes captures/<name>.pcap next to this script's directory. start returns
# once tcpdump is listening, so traffic generated right after is not missed.
set -uo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/captures"
mkdir -p "$dir"
cmd="${1:?start or stop}"
name="${2:?capture name}"
pcap="$dir/$name.pcap" pidf="$dir/$name.pid" logf="$dir/$name.log"

case "$cmd" in
start)
  peer="${3:?peer ip}"; shift 3
  [[ $# -gt 0 ]] || { echo "at least one port"; exit 1; }
  command -v tcpdump >/dev/null || { echo "tcpdump is not installed: no capture"; exit 1; }
  # The interface the kernel routes the peer through: eth0 on Lima, ens5 on EC2.
  iface="$(ip -o route get "$peer" | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
  [[ -n "$iface" && "$iface" != lo ]] || { echo "no route to $peer off this host"; exit 1; }
  ports=""
  for p in "$@"; do ports="${ports:+$ports or }port $p"; done
  filter="host $peer and tcp and ($ports)"
  [[ -f "$pidf" ]] && sudo kill -INT "$(cat "$pidf")" 2>/dev/null
  rm -f "$pcap" "$logf" "$pidf"
  # Immediate mode hands each packet over as it arrives (otherwise a short
  # capture can end before the kernel's first buffer block is handed over, and
  # comes back empty); -U writes each one out at once.
  sudo sh -c "tcpdump -Z root -i '$iface' -s 0 --immediate-mode -U -w '$pcap' '$filter' >'$logf' 2>&1 & echo \$! > '$pidf'"
  for _ in $(seq 30); do
    grep -q 'listening on' "$logf" 2>/dev/null && break
    sleep 0.1
  done
  if grep -q 'listening on' "$logf" 2>/dev/null; then
    echo "capturing on $iface: $filter"
  else
    echo "tcpdump did not start:"; cat "$logf"; exit 1
  fi
  ;;
stop)
  [[ -f "$pidf" ]] || { echo "no capture named $name is running"; exit 1; }
  pid="$(cat "$pidf")"
  sleep 0.5                       # let the last packets land
  sudo kill -INT "$pid" 2>/dev/null
  for _ in $(seq 30); do sudo kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  rm -f "$pidf"
  sudo chown "$(id -u):$(id -g)" "$pcap" 2>/dev/null
  sed -n 's/^\([0-9]* packets captured\)$/\1/p' "$logf"
  ;;
*)
  echo "usage: node-capture.sh start <name> <peer-ip> <port>... | stop <name>"; exit 1 ;;
esac

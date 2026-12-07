#!/usr/bin/env bash
# The three nodes and how to reach them. Sourced by lib/demo.sh.
#
# .env names each node's target:
#
#   NODE_A=lima:pqc-a                 a local Lima VM, reached with the ssh
#                                     config Lima writes for it
#   NODE_B=ssh:ec2-user@203.0.113.10  any Linux box you can ssh to
#
# Every command goes over ssh, with one ControlMaster per node so an act's
# dozens of calls share one handshake. Lima's own ssh config already sets one
# up; for ssh targets the socket lives under $NODES_SOCK_DIR.
#
#   on <node> <cmd>      run cmd on a, b or c, through a login shell
#   node_sync <node>     copy the demo to the node (nothing is shared)
#   node_dir <node>      where the demo lives on the node
#   node_label <node>    "A (lima:pqc-a)" for the screen
#   node_name <node>     the name the other nodes use to reach it
#   node_ip <node>       its address on the network the nodes share

[[ -n "${_PQC_NODES_DONE:-}" ]] && return 0

DEMO_DIR="${DEMO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
export DEMO_DIR

if [[ -f "$DEMO_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  . "$DEMO_DIR/.env"
  set +a
fi

export NODE_A="${NODE_A:-lima:pqc-a}"
export NODE_B="${NODE_B:-lima:pqc-b}"
export NODE_C="${NODE_C:-lima:pqc-c}"
export REMOTE_DIR="${REMOTE_DIR:-pqc-demo}"
NODES_SOCK_DIR="${NODES_SOCK_DIR:-${TMPDIR:-/tmp}/pqc-demo-ssh}"
mkdir -p "$NODES_SOCK_DIR" && chmod 700 "$NODES_SOCK_DIR"

# shellcheck disable=SC2034  # used by the scripts that source this file
NODES=(a b c)

_upper() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }

# The NODE_X spec for a node.
node_spec() {
  local v
  v="NODE_$(_upper "$1")"
  printf '%s' "${!v}"
}

# ssh options and destination for a node, into the _SSH array. No mapfile or
# associative arrays anywhere here: macOS still ships bash 3.2.
_node_ssh_args() {
  local spec kind target
  spec="$(node_spec "$1")"
  kind="${spec%%:*}"
  target="${spec#*:}"
  case "$kind" in
  lima)
    _SSH=(-F "$HOME/.lima/$target/ssh.config" -o LogLevel=ERROR "lima-$target")
    ;;
  ssh)
    _SSH=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR
          -o ControlMaster=auto -o ControlPersist=120s -o "ControlPath=$NODES_SOCK_DIR/%C")
    [[ -n "${SSH_KEY:-}" ]] && _SSH+=(-i "${SSH_KEY/#\~/$HOME}" -o IdentitiesOnly=yes)
    _SSH+=("$target")
    ;;
  *)
    printf '  \033[31m✗\033[0m NODE_%s="%s": expected lima:<vm> or ssh:<user@host>\n' \
      "$(_upper "$1")" "$spec" >&2
    return 1
    ;;
  esac
}

# Quote a string as one word for the remote shell, which re-parses the command.
_q() { local s=$1 q=\'; printf '%s%s%s' "$q" "${s//$q/$q\\$q$q}" "$q"; }

# Run a command on a node. stdin passes through, for node_sync's tar stream.
on() {
  local _SSH
  _node_ssh_args "$1" || return 1
  ssh "${_SSH[@]}" "bash -lc $(_q "$2")"
}

# Per-node cache in plain variables (_PQC_<what>_<node>).
_cache_get() { local v="_PQC_$1_$2"; printf '%s' "${!v:-}"; }
_cache_set() { printf -v "_PQC_$1_$2" '%s' "$3"; }

node_label() {
  printf '%s (%s)' "$(_upper "$1")" "$(node_spec "$1")"
}

# Where the demo lives on the node: REMOTE_DIR under the login user's home.
node_dir() {
  if [[ -z "$(_cache_get DIR "$1")" ]]; then
    if [[ "$REMOTE_DIR" == /* ]]; then
      _cache_set DIR "$1" "$REMOTE_DIR"
    else
      _cache_set DIR "$1" "$(on "$1" 'printf %s "$HOME"')/$REMOTE_DIR"
    fi
  fi
  _cache_get DIR "$1"
}

# The node's address on the shared network: the source address of its route
# out, which is what its peers see. NODE_X_IP overrides it.
node_ip() {
  local v
  v="NODE_$(_upper "$1")_IP"
  if [[ -n "${!v:-}" ]]; then printf '%s' "${!v}"; return; fi
  if [[ -z "$(_cache_get IP "$1")" ]]; then
    _cache_set IP "$1" "$(on "$1" "ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'")"
  fi
  _cache_get IP "$1"
}

# The name the other nodes use for it. Lima's user-v2 network resolves
# lima-<vm>.internal; on ssh targets the node's own FQDN (an EC2 private DNS
# name resolves inside its VPC). NODE_X_NAME overrides either.
node_name() {
  local v spec
  v="NODE_$(_upper "$1")_NAME"
  if [[ -n "${!v:-}" ]]; then printf '%s' "${!v}"; return; fi
  if [[ -z "$(_cache_get NAME "$1")" ]]; then
    spec="$(node_spec "$1")"
    if [[ "$spec" == lima:* ]]; then
      _cache_set NAME "$1" "lima-${spec#lima:}.internal"
    else
      _cache_set NAME "$1" "$(on "$1" 'hostname -f 2>/dev/null || hostname')"
    fi
  fi
  _cache_get NAME "$1"
}

# Copy the demo to a node. tar over ssh: rsync is not on a stock Amazon Linux
# box. .env stays on the laptop; policy templating happens here.
node_sync() {
  local dir
  dir="$(node_dir "$1")"
  on "$1" "mkdir -p '$dir/captures'"
  tar -C "$DEMO_DIR" --no-xattrs \
      --exclude='.env' --exclude='.git' --exclude='.DS_Store' --exclude='captures' \
      -czf - app lib | on "$1" "tar -C '$dir' -xzf -"
}

# Is the node reachable and, for Lima, running?
node_ready() {
  local spec
  spec="$(node_spec "$1")"
  if [[ "$spec" == lima:* ]] && command -v limactl >/dev/null; then
    [[ "$(limactl list --format '{{.Status}}' "${spec#lima:}" 2>/dev/null)" == "Running" ]] || return 1
  fi
  on "$1" true >/dev/null 2>&1
}

_PQC_NODES_DONE=1

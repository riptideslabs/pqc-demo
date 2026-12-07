#!/usr/bin/env bash
# Assert the laptop and all three nodes are ready, then resolve what every
# manifest needs. Sourced by every act (after lib/demo.sh); act 0 prints more.
#
# Exports:
#   TRUST_DOMAIN                  the control plane's trust domain
#   A_DAEMON_WID ... C_DAEMON_WID each node's daemon workload ID, for
#                                 spec.scope.daemon.id
#   A_IP ... C_IP, A_NAME ...     how the nodes reach each other
#   RT_A ... RT_C                 the container runtime on each node
#
# Any of them can be set in .env to skip its lookup.

[[ -n "${_PQC_PREFLIGHT_DONE:-}" ]] && return 0

_pf_die() { printf '  %s✗ %s%s\n' "$R" "$1" "$N" >&2; exit 1; }

printf '%sPreflight%s\n' "$B" "$N"

for t in ssh tar jq envsubst curl "$CTL_BIN"; do
  command -v "$t" >/dev/null || _pf_die "$t is not on PATH"
done
# A call refreshes an expired access token by itself; only a failed one counts.
if ! "$CTL_BIN" ctl get verifiers -n riptides-system >/dev/null 2>&1; then
  [[ "$("$CTL_BIN" context status 2>&1)" == *"Expires:"*expired* ]] \
    && _pf_die "$CTL_BIN's login has expired: run $CTL_BIN context login"
  _pf_die "$CTL_BIN cannot reach the control plane: run $CTL_BIN context status"
fi
good "laptop: $CTL_BIN logged in to $(cp_url)"

for n in "${NODES[@]}"; do
  U="$(_upper "$n")"
  node_ready "$n" || _pf_die "$(node_label "$n") is not reachable"
  on "$n" 'sudo -n true' 2>/dev/null || _pf_die "$(node_label "$n"): passwordless sudo is required"
  node_sync "$n" || _pf_die "$(node_label "$n"): could not copy the demo to $(node_dir "$n")"

  health="$(on "$n" 'cat /sys/module/riptides/health 2>/dev/null' || true)"
  [[ "$health" == OK* ]] \
    || _pf_die "$(node_label "$n"): driver health is '${health:-absent}', expected OK (is Riptides installed? make join)"
  [[ "$(on "$n" 'systemctl is-active riptides' 2>/dev/null || true)" == active ]] \
    || _pf_die "$(node_label "$n"): the riptides daemon is not active (journalctl -u riptides)"

  missing="$(on "$n" 'for t in curl jq tcpdump python3 timeout; do command -v $t >/dev/null || printf "%s " $t; done')"
  [[ -z "$missing" ]] || _pf_die "$(node_label "$n"): missing $missing(make prepare)"

  v="RT_$U"
  if [[ -z "${!v:-}" ]]; then
    for cand in "sudo nerdctl" "sudo docker"; do
      if on "$n" "$cand compose version >/dev/null 2>&1 && $cand info >/dev/null 2>&1"; then
        printf -v "$v" '%s' "$cand"
        break
      fi
    done
  fi
  [[ -n "${!v:-}" ]] || _pf_die "$(node_label "$n"): no running container runtime with compose (make prepare)"
  export "${v?}"

  cfg="$(on "$n" 'sudo cat /sys/module/riptides/config' 2>/dev/null || true)"
  td="$(jq -r '.trust_domain // empty' <<<"$cfg" 2>/dev/null || true)"
  [[ -n "$td" ]] || _pf_die "$(node_label "$n"): no trust domain in /sys/module/riptides/config"
  if [[ -z "${TRUST_DOMAIN:-}" ]]; then
    TRUST_DOMAIN="$td"
  elif [[ "$td" != "$TRUST_DOMAIN" ]]; then
    _pf_die "$(node_label "$n") is in trust domain $td, the others in $TRUST_DOMAIN: join all three to one control plane"
  fi

  # The daemon's workload ID differs from its local id; the control plane has
  # it. Retried, because a single dropped stream should not end the act.
  v="${U}_DAEMON_WID"
  if [[ -z "${!v:-}" ]]; then
    did="$(jq -r '.daemon_id // empty' <<<"$cfg" 2>/dev/null || true)"
    [[ -n "$did" ]] || did="$(on "$n" 'sudo cat /var/lib/riptides/.daemonid' 2>/dev/null || true)"
    for _ in 1 2 3; do
      wid="$("$CTL_BIN" ctl get daemons "$did" -o json 2>/dev/null | jq -r '.spec.workloadID // empty' 2>/dev/null || true)"
      [[ -n "$wid" ]] && break
      sleep 2
    done
    [[ -n "$wid" ]] || _pf_die "$(node_label "$n"): the control plane has no daemon ${did:-<unknown>} (set ${v} in .env)"
    printf -v "$v" '%s' "$wid"
  fi
  export "${v?}"

  printf -v "${U}_IP" '%s' "$(node_ip "$n")"
  printf -v "${U}_NAME" '%s' "$(node_name "$n")"
  export "${U}_IP" "${U}_NAME"
  ip_v="${U}_IP"; name_v="${U}_NAME"; wid_v="${U}_DAEMON_WID"
  good "$(node_label "$n"): healthy, joined as ${!wid_v}, reached as ${!name_v} (${!ip_v})"
done

export TRUST_DOMAIN
good "trust domain: $TRUST_DOMAIN"
_PQC_PREFLIGHT_DONE=1

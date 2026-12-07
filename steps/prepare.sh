#!/usr/bin/env bash
# Install what the nodes lack: a container runtime with compose, curl, jq,
# tcpdump and python3. It changes the machines, so it is a separate, explicit
# command, run once per node. Idempotent. Riptides itself is `make join`.
#
# Lima's Ubuntu ships nerdctl and containerd but leaves the system containerd
# stopped (it runs rootless, whose "host" network is a namespace of its own,
# which Riptides would not see). Amazon Linux 2023 ships docker without the
# compose plugin.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$DEMO_DIR/lib/demo.sh"

COMPOSE_VERSION="${COMPOSE_VERSION:-v2.39.4}"

act "Preparing the nodes"

for n in "${NODES[@]}"; do
  step "$(node_label "$n")"
  node_ready "$n" || { bad "not reachable"; continue; }
  on "$n" '
    set -e
    # A fresh VM may still be running cloud-init or unattended-upgrades.
    command -v cloud-init >/dev/null && { sudo cloud-init status --wait >/dev/null 2>&1 || true; }
    lock="-o DPkg::Lock::Timeout=600"
    if command -v dnf >/dev/null; then pm="sudo dnf install -y -q"; else pm="sudo DEBIAN_FRONTEND=noninteractive apt-get $lock install -y -qq"; fi
    want=""
    for t in curl jq tcpdump python3; do command -v $t >/dev/null || want="$want $t"; done
    command -v timeout >/dev/null || want="$want coreutils"
    if ! command -v nerdctl >/dev/null && ! command -v docker >/dev/null; then want="$want docker"; fi
    if [ -n "$want" ]; then
      echo "installing:$want"
      command -v apt-get >/dev/null && sudo apt-get $lock update -qq
      $pm $want >/dev/null
    else
      echo "packages: nothing to install"
    fi
    for svc in containerd docker; do
      if systemctl cat $svc.service >/dev/null 2>&1; then
        sudo systemctl enable --now $svc >/dev/null 2>&1 || true
        echo "$svc: $(systemctl is-active $svc)"
      fi
    done' 2>&1 | sed 's/^/    /'
  # The compose plugin is one binary, per architecture.
  if on "$n" 'command -v docker >/dev/null && ! command -v nerdctl >/dev/null && ! sudo docker compose version >/dev/null 2>&1'; then
    onrun "$n" "set -e
      case \$(uname -m) in x86_64) a=x86_64 ;; aarch64|arm64) a=aarch64 ;; *) echo unsupported; exit 1 ;; esac
      sudo mkdir -p /usr/libexec/docker/cli-plugins
      sudo curl -fsSL -o /usr/libexec/docker/cli-plugins/docker-compose \
        https://github.com/docker/compose/releases/download/$COMPOSE_VERSION/docker-compose-linux-\$a
      sudo chmod +x /usr/libexec/docker/cli-plugins/docker-compose
      sudo docker compose version | head -1"
  fi
  if on "$n" '(sudo nerdctl compose version && sudo nerdctl info) >/dev/null 2>&1 || (sudo docker compose version && sudo docker info) >/dev/null 2>&1'; then
    good "container runtime with compose is running"
  else
    bad "no running container runtime with compose"
  fi
done

step "Next"
note "make join, then make check"
printf '\n'

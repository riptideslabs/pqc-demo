# Riptides post-quantum key exchange demo, across three machines.
#
#   make prepare   install what the nodes lack (container runtime, tcpdump, ...)
#   make join      join the three nodes, each with its own join token
#   make up        start the app on A, B and C (no policy)
#   make act0 .. make act6
#   make reset     delete the demo policy, restore kex_groups, restart the app
#   make down      delete the demo policy, restore kex_groups, remove the app
#
# DEMO_NOPAUSE=1 runs an act end to end without waiting for a keypress.

SHELL := /usr/bin/env bash
STEPS := $(CURDIR)/steps

.PHONY: help prepare join check up act0 act1 act2 act3 act4 act5 act6 all reset down logs-a logs-b logs-c shell-a shell-b shell-c lint
.DEFAULT_GOAL := help

help: ## List available targets
	@grep -hE '^[a-zA-Z0-9_ -]+:.*?## ' $(MAKEFILE_LIST) \
	 | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

prepare: ## Install a container runtime, curl, jq, tcpdump, python3 on the nodes
	@bash $(STEPS)/prepare.sh

join: ## Join A, B and C to riptides-cli's control plane, one join token each
	@bash $(STEPS)/join.sh

check: act0 ## Same as act0

up: ## Start the app: curl+redis-cli on A, httpbin+redis on B, curl+httpbin+nginx on C
	@bash $(STEPS)/up.sh

act0: ## Act 0 — the nodes, their drivers, and what each act needs
	@bash $(STEPS)/act0-check.sh

act1: ## Act 1 — harvest now: plaintext on the wire between A and B
	@bash $(STEPS)/act1-harvest.sh

act2: ## Act 2 — hybrid by default: X25519MLKEM768 on every mTLS handshake
	@bash $(STEPS)/act2-hybrid.sh

act3: ## Act 3 — agility: ML-KEM-1024 on B at runtime (needs runtime kex_groups)
	@bash $(STEPS)/act3-agility.sh

act4: ## Act 4 — the weak link: C only does X25519 (needs runtime kex_groups)
	@bash $(STEPS)/act4-weak-link.sh

act5: ## Act 5 — enforcement: requirePostQuantum
	@bash $(STEPS)/act5-enforce.sh

act6: ## Act 6 — inventory: the console's Key Exchange view
	@bash $(STEPS)/act6-inventory.sh

all: act0 act1 act2 act3 act4 act5 act6 ## Run every act in order

reset: ## Delete the demo policy, restore kex_groups, restart the app
	@bash $(STEPS)/reset.sh

down: ## Delete the demo policy, restore kex_groups, remove the app
	@bash $(STEPS)/reset.sh --down

logs-a logs-b logs-c: ## Tail a node's riptides daemon log
	@bash -c 'source $(CURDIR)/lib/nodes.sh; on $(@:logs-%=%) "sudo journalctl -u riptides -f"'

shell-a shell-b shell-c: ## Open a shell on a node, in the demo directory
	@bash -c 'source $(CURDIR)/lib/nodes.sh; n=$(@:shell-%=%); _node_ssh_args $$n; exec ssh -t "$${_SSH[@]}" "cd $$(node_dir $$n) 2>/dev/null; exec bash -l"'

lint: ## shellcheck and a compile check, as CI runs them
	@shellcheck -x -S warning lib/*.sh steps/*.sh app/*.sh
	@python3 -m py_compile lib/kex-sniff.py && echo "shellcheck clean, kex-sniff.py compiles"

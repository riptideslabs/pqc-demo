# Riptides post-quantum key exchange demo

**Riptides puts a hybrid post-quantum key exchange under plain TCP traffic between machines, with no change to the applications.** This demo shows it across three nodes, with real network cards in between: what a recorder on the network keeps today, how that changes once Riptides identities are applied, how the key exchange can be changed at runtime, how a node that never got the update shows up, and how policy refuses it.

It is shaped like [core-demo](https://github.com/riptideslabs/core-demo): unmodified upstream containers (curl, redis-cli, go-httpbin, redis, nginx), acts that pause between steps, and printed evidence for every claim: packet captures taken on the nodes' network cards and decoded on the spot, the kernel's own connection table, its log, and the control plane's telemetry.

## What is post-quantum here, and what is not

**Only the key exchange.** Every mTLS handshake between Riptides nodes negotiates `X25519MLKEM768` (codepoint `0x11ec`): an X25519 exchange and an ML-KEM-768 encapsulation, both feeding the session keys. An attacker who records the traffic today has to break both to read it later.

**Certificates and signatures are still classical.** Workload certificates are signed with ECDSA or RSA; post-quantum signatures are not in use. So this protects against *record now, decrypt later*, the threat to data in transit today. It does not protect against a future attacker with a quantum computer forging certificates in a live handshake; that needs post-quantum signatures, which this demo does not show.

The Riptides docs describe the design, including the symmetric layer, in [Quantum Safety](https://docs.riptides.io/concepts/kernel-module/#quantum-safety).

## The acts

| Act | Shows | Needs |
| --- | ----- | ----- |
| 0 | **Check**: three joined nodes, their versions, `/sys/module/riptides/features`, `kex_groups`, reachability, trust domain, daemon workload IDs | any release |
| 1 | **Harvest now**: no policy, a capture on B while A calls it, packets carrying the payload in plaintext | any release |
| 2 | **Hybrid by default**: MUTUAL identities, zero plaintext packets, the decoded ClientHello and ServerHello with `X25519MLKEM768`, `kex_group` in both kernels, the handshake log | any release; `tls.group` in the log needs a recent driver |
| 3 | **Agility**: B's `kex_groups` rewritten while it runs; the next handshake is ML-KEM-1024 and its ClientHello needs two TCP segments | a driver with runtime `kex_groups` |
| 4 | **The weak link**: C only does X25519; its handshakes fall back to classical, through a HelloRetryRequest where a hybrid-first client meets it, and the console marks them Classical | a driver with runtime `kex_groups`; the console's Key Exchange view for the last step |
| 5 | **Enforcement**: `requirePostQuantum` on B refuses C while A carries on; on A it refuses a peer without Riptides; a rule-level `false` exempts one destination | `requirePostQuantum` support on the nodes and the control plane |
| 6 | **Inventory**: the console's Key Exchange column and filter, A↔B post-quantum, C↔B classical | the console's Key Exchange view |

Every act checks what it needs first (the driver's `features` and `kex_groups` files, the control plane's CRD and GraphQL schema) and, when it is missing, says so and skips instead of failing.

## The topology

```
            A  client                      B  server                     C  the weak link
     ┌──────────────────────┐       ┌──────────────────────┐      ┌──────────────────────────┐
     │ curl (pqc-client)  ──┼─:8080─┼─▶ go-httpbin          │◀─────┼── curl (pqc-client)      │
     │ redis-cli loop     ──┼─:6379─┼─▶ redis               │      │                          │
     │                    ──┼───────┼──────────────────────┼─:8080▶│ go-httpbin (identified)   │
     │                    ──┼───────┼──────────────────────┼─:9090▶│ nginx (no identity)       │
     │ Riptides (default)   │       │ Riptides (default)   │      │ Riptides, kex_groups=X25519 │
     └──────────────────────┘       └──────────────────────┘      └──────────────────────────┘
                     every arrow crosses a real network card: captures are taken there
```

- **A** runs the clients. **B** runs the servers. **C** runs a client that calls B, an identified server that A calls, and a plain server that has no identity at all, so to A it looks like a host without Riptides.
- Each `WorkloadIdentity` is scoped to its own node's daemon workload ID, so the same binary on another node does not pick it up. The `Service` entries name each server by its node's hostname and address.
- C serves one identified endpoint because a HelloRetryRequest only happens on the server side: a client that offers only X25519 (C calling B) gets a classical handshake straight away, while a hybrid-first client (A) calling C is asked to retry with X25519.

## 1. A control plane and the CLI

As in core-demo, and as the [Riptides docs](https://docs.riptides.io) describe: sign up at <https://console.riptides.io>, install `riptides-cli` (`brew install --cask riptides-cli`, or the packages on <https://github.com/riptides-packages/daemon/releases>), and log in:

```bash
riptides-cli context add --url https://<your-env>.console.riptides.io
riptides-cli context status
```

## 2. Three nodes

Copy `.env.example` to `.env` and name each node's target:

```bash
NODE_A=lima:pqc-a              # a local Lima VM
NODE_B=ssh:ec2-user@203.0.113.10   # or any Linux box you can ssh to
```

**Three Lima VMs** on Lima's `user-v2` network reach each other as `lima-<vm>.internal`:

```bash
for n in a b c; do
  limactl create --name=pqc-$n --cpus=2 --memory=3 --disk=20 \
    --network=lima:user-v2 --mount-none --tty=false template:ubuntu-26.04
  limactl start pqc-$n
done
```

Use an LTS release: the installer fetches a driver built for the node's exact kernel, and those are built for Ubuntu 22.04, 24.04 and 26.04 (on 26.10 the install stops with `distro_version "26.10" is not valid`).

**Three Amazon Linux 2023 EC2 instances** in one VPC work the same way with `ssh:ec2-user@…` and `SSH_KEY`. Their security group has to allow TCP 8080, 6379 and 9090 and ICMP between them. The nodes reach each other by private DNS name by default; set `NODE_B_NAME` and `NODE_B_IP` in `.env` to override.

Then install what the nodes lack (a container runtime with compose, tcpdump, jq, python3) and join them. `make join` creates a JoinToken verifier if there is none and **one single-use join token per node**, and runs the documented installer on each:

```bash
make prepare
make join
make check      # act 0
```

The demo is copied to each node (`~/pqc-demo`); `.env` never is. Policy templating happens on your laptop.

## 3. Run it

```bash
make up         # the app on all three nodes, plaintext, no policy
make act1       # … through make act6
make reset      # delete the demo policy, put kex_groups back, restart the app
make down       # the same, and remove the containers
```

Each act pauses between steps. `DEMO_NOPAUSE=1 make act2` runs straight through.

## What each act shows

### Act 1: harvest now

With no policy, B captures every packet between it and A on its network card while A's curl sends a request carrying `X-Account: harvest-now-decrypt-later` and A's redis-cli writes `pqc:secret`. `lib/kex-sniff.py count` reports how many packets carry each payload, out of all packets with payload, and the capture stays on B as `captures/act1.pcap`: the file a recorder keeps.

### Act 2: hybrid by default

Applies MUTUAL identities for A's two clients and B's two servers. Nothing in them mentions key exchange. Then:

1. **The same capture, the same count**: zero packets carry either payload, out of roughly the same number of packets.
2. **The handshake, decoded** from that capture by `lib/kex-sniff.py hello`: the ClientHello's `supported_groups` and its `key_share` for `X25519MLKEM768 (0x11ec)`, 1216 bytes (X25519's 32 plus ML-KEM-768's 1184-byte public key), and the ServerHello choosing it. The ClientHello is about 1.1 KB larger than a classical one; act 4 captures a classical one to compare.
3. **`kex_group` in `/proc/riptides/connections`** on A (the client end) and B (the server end) of a live connection.
4. **The `riptides.tls.handshake` log**, read back from the control plane's telemetry. Recent drivers add `tls.group` to it, so a classical fallback shows up there too; older ones log the handshake without it.

### Act 3: agility

`/sys/module/riptides/parameters/kex_groups` is the ordered list of groups the driver offers and accepts, read by every new handshake and writable by root at runtime. The act writes `SECP384R1MLKEM1024,X25519,SECP256R1,SECP384R1` on B, captures the next handshake from A, and puts the old list back afterwards (`lib/kexgroups.sh` keeps a copy on the node and restores it from a trap, so a failed act still restores it, and `make reset` restores anything left over).

The ML-KEM-768 hybrids are left out on purpose. B takes the first key share the client sends if it allows that group, so while B still allowed `X25519MLKEM768`, A's share for it would win whatever B's order. With it gone, B answers A's `X25519MLKEM768` share with a HelloRetryRequest for `SECP384R1MLKEM1024 (0x11ed)`, and A's second ClientHello carries a 1665-byte key share: too big for one TCP segment. The decoder reports segments as the ClientHello's size against the receiver's MSS rather than counting frames, because segmentation offload merges segments into one larger frame in a capture.

### Act 4: the weak link

C's `kex_groups` is set to `X25519` alone: a node that never got the post-quantum update. Its connections still work, which is the problem:

- **C calls B.** C's ClientHello offers only X25519; B accepts it. Classical, and the ClientHello is ~1.1 KB smaller than A's from act 2.
- **A calls C's identified server.** A leads with an `X25519MLKEM768` share; C cannot do it and sends a HelloRetryRequest for X25519; A falls back. Classical again.
- C's kernel shows `kex_group: X25519`, and the console marks these connections **Classical**.

### Act 5: enforcement

`requirePostQuantum` is a `connection.tls` field on an identity and on each egress or ingress rule. On an identity it makes the driver refuse a peer that cannot do a hybrid exchange instead of falling back, and refuse a peer without Riptides instead of passing the connection through. On a rule, `false` is an exception and unset inherits.

1. `requirePostQuantum: true` on B's httpbin: A still gets 200, C is refused, and B's kernel log gives the reason `post_quantum_required`.
2. The same on A's curl: A no longer reaches C's plain server, which has no Riptides policy and so cannot do a hybrid exchange.
3. An egress rule for C's plain server with `requirePostQuantum: false` exempts that one destination.
4. The same switches in the console: the identity form has a switch on the identity and an Inherit / Required / Not required select on each egress or ingress rule; the act reads the YAML back after you change them there.

### Act 6: inventory

The console's connection inventory has a Key Exchange column and filter, backed by the `connectionKeyExchanges` GraphQL query. The act lists the demo's connections of the last hour: A↔B post-quantum, C↔B classical. A connection is classical if any of its handshakes was.

## How the evidence is gathered

- **Captures** run on the receiving node's real interface (`ip route get <peer>` picks it: `eth0` on Lima, `ens5` on EC2), filtered to the peer and the act's ports, with `tcpdump -w`.
- **`lib/kex-sniff.py`** is standard-library Python, so it runs on a stock node without tshark. It reassembles each TCP direction by sequence number, skips the Riptides metadata exchange that runs in the clear ahead of the TLS handshake, and decodes ClientHello, HelloRetryRequest and ServerHello. Each connection ends with a `RESULT` line the acts check.
- **`/proc/riptides/connections`** lists live sockets only, so `lib/node-conns.sh` polls it while a long-lived connection is open.
- **The console API** is called with `riptides-cli`'s own login; the token is read from its context directory and never printed.

## Layout

```
app/        one compose file per node, nginx's conf, the redis-cli loop
policies/   services, identities per node, and act 5's requirePostQuantum variants
lib/        demo.sh (step runner), nodes.sh (ssh to the nodes), preflight.sh,
            kexgroups.sh, kex-sniff.py, node-capture.sh, node-conns.sh
steps/      prepare, join, up, reset, and one script per act
```

## Teardown

```bash
make down                                  # policy, kex_groups and containers
for n in a b c; do limactl delete -f pqc-$n; done   # the Lima VMs, if you made them for this
```

Riptides itself stays installed on the nodes, and the joined daemons stay registered on the control plane.

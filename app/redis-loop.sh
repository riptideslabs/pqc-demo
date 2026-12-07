#!/bin/sh
# A's Redis client: write a secret to B, read it back, wait, repeat. Each
# iteration opens new connections, so a policy change shows up in
# `logs pqc-redis-cli` within one loop.
#
# Each call is bounded by a timeout: a connection cut under it (a driver
# reload, say) would otherwise leave redis-cli waiting forever.
#
# The value goes in on stdin, never in argv: a workload's identity is derived
# partly from its command line, and a changing argv would mint a new workload
# every iteration.
INTERVAL="${INTERVAL:-4}"
REDIS_HOST="${REDIS_HOST:?REDIS_HOST is the name of node B}"

while true; do
    out=$(printf 'set pqc:secret account-%s\n' "$(date +%s)" |
          timeout 8 redis-cli -h "$REDIS_HOST" -p 6379 2>&1)
    if [ "$out" = "OK" ]; then
        echo "$(date +%T) redis OK   get=$(printf 'get pqc:secret\n' |
             timeout 8 redis-cli -h "$REDIS_HOST" -p 6379 2>&1)"
    else
        echo "$(date +%T) redis FAIL ${out:-timed out}"
    fi
    sleep "$INTERVAL"
done

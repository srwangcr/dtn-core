#!/usr/bin/env bash
# TRL 5 host-side integration testbed: three dtn-core nodes linked by UDP.
#
# Smoke test: three daemons ingest a canonical bundle and seal it into their
# WAL. It is NOT a forwarding chain and NOT a physical 3-node ESP32/LoRa
# topology; store-and-forward is covered by tests/multinode_topology.rs and the
# hardware gate remains documented in docs/TRL_EVIDENCE_PLAN.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo build --bins

TMPDIR_RUN="${TMPDIR:-/tmp}/dtn-core-testbed-$$"
mkdir -p "$TMPDIR_RUN"
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    # Keep the logs: they are the evidence this script prints the path for.
}
trap cleanup EXIT

for port in 4556 4557 4558; do
    DTN_WAL_PATH="$TMPDIR_RUN/node-$port.wal" \
        ./target/debug/dtnd "127.0.0.1:$port" >"$TMPDIR_RUN/node-$port.log" 2>&1 &
    PIDS+=("$!")
done
sleep 1

for port in 4556 4557 4558; do
    ./target/debug/dtn-cli send "127.0.0.1:$port" "TLM node $port OK"
done
sleep 1

echo "Topología host de 3 nodos activa. Logs: $TMPDIR_RUN"
for port in 4556 4557 4558; do
    echo "--- node $port ---"
    tail -n 8 "$TMPDIR_RUN/node-$port.log"
done

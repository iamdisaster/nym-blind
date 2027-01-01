#!/usr/bin/env bash
# Start 4 local blind relays and write unsigned_topology.json from their READY logs.
#
# With STORAGE_DIR=<folder>, the relays keep their keys there. The next start with the same
# folder brings back the same relays, and its topology.json stays valid.
set -euo pipefail

die() {
    echo "ERROR: $*" >&2
    exit 1
}

STORAGE_DIR="${STORAGE_DIR:-}"
if [[ -n "$STORAGE_DIR" ]]; then
    umask 077
    mkdir -p "$STORAGE_DIR"
    # A relative path counts from where the script was called.
    STORAGE_DIR="$(cd "$STORAGE_DIR" && pwd)"
    : "${OUT:=$STORAGE_DIR/topology.json}" "${LOG_DIR:=$STORAGE_DIR/logs}"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RELAY_BIN="$ROOT/target/release/blind_relay"
CLIENT_BIN="$ROOT/target/release/nym-blind"
OUT="${OUT:-$ROOT/unsigned_topology.json}"
LOG_DIR="${LOG_DIR:-$ROOT/logs}"
NYM_MODE="${NYM_MODE:-nym-default}"
READY_TIMEOUT="${READY_TIMEOUT:-120}"
RELAY_COUNT=4

STARTED_PIDS=()
SUCCESS=0

cleanup_started_relays() {
    local pid
    for pid in "${STARTED_PIDS[@]+"${STARTED_PIDS[@]}"}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
}

on_exit() {
    if [[ "$SUCCESS" -ne 1 ]]; then
        cleanup_started_relays
    fi
}

trap on_exit EXIT

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "missing command: $1"
}

extract_field() {
    local log_file="$1"
    local label="$2"
    awk -F': ' -v label="$label" '
        $1 ~ "^[[:space:]]*" label "[[:space:]]*$" {
            print $2
            exit
        }
    ' "$log_file"
}

wait_for_ready() {
    local log_file="$1"
    local pid="$2"
    local waited=0

    while (( waited < READY_TIMEOUT )); do
        if grep -qx 'READY' "$log_file" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "ERROR: relay pid $pid exited before READY" >&2
            cat "$log_file" >&2 || true
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done

    echo "ERROR: timed out after ${READY_TIMEOUT}s waiting for READY in $log_file" >&2
    cat "$log_file" >&2 || true
    return 1
}

need_cmd awk
need_cmd grep
need_cmd jq
need_cmd od

[[ -x "$RELAY_BIN" ]] || die "missing $RELAY_BIN. Build with: cargo build --release -p relay -p nym-blind-cli"

KEPT=0
if [[ -n "$STORAGE_DIR" ]]; then
    need_cmd flock
    # The relays inherit the lock, so it is free again when the last one has stopped.
    exec 9> "$STORAGE_DIR/.lock"
    flock -n 9 || die "the relays of $STORAGE_DIR are already running"
    if [[ -f "$OUT" ]]; then
        [[ -z "${EPOCH_ID:-}${EPOCH_SEED:-}" ]] ||
            die "$OUT already has an epoch. Leave out EPOCH_ID and EPOCH_SEED, or remove the file to begin a new one"
        EPOCH_ID="$(jq -r .epoch_id "$OUT")"
        EPOCH_SEED="$(jq -r .epoch_seed "$OUT")"
        KEPT=1
    fi
fi

EPOCH_ID="${EPOCH_ID:-1}"
[[ "$EPOCH_ID" =~ ^[0-9]+$ ]] || die "EPOCH_ID must be an integer"

mkdir -p "$LOG_DIR"

EPOCH_SEED="${EPOCH_SEED:-$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')}"
[[ "$EPOCH_SEED" =~ ^[0-9a-fA-F]{64}$ ]] || die "EPOCH_SEED must be 64 hex characters"

echo "Repository : $ROOT"
echo "Epoch      : $EPOCH_ID"
echo "EPOCH_SEED : $EPOCH_SEED"
echo "Nym mode   : $NYM_MODE"
echo "Keys       : ${STORAGE_DIR:-in memory, gone when the relays stop}"
echo "Logs       : $LOG_DIR"
echo

declare -a RELAY_IDS=()
declare -a RELAY_ADDRS=()

for i in $(seq 1 "$RELAY_COUNT"); do
    log_file="$LOG_DIR/unsigned-relay$i.log"
    : > "$log_file"
    identity=()
    [[ -z "$STORAGE_DIR" ]] || identity=(--identity persistent --storage-dir "$STORAGE_DIR/relay-$i")
    "$RELAY_BIN" \
        --nym-mode "$NYM_MODE" \
        --epoch-id "$EPOCH_ID" \
        --epoch-seed "$EPOCH_SEED" \
        "${identity[@]+"${identity[@]}"}" \
        > "$log_file" 2>&1 &
    STARTED_PIDS+=("$!")
    echo "Started relay $i pid ${STARTED_PIDS[-1]}"
done

echo
echo "Waiting for all relays to become READY..."

for i in $(seq 1 "$RELAY_COUNT"); do
    log_file="$LOG_DIR/unsigned-relay$i.log"
    pid="${STARTED_PIDS[$((i - 1))]}"
    wait_for_ready "$log_file" "$pid" || exit 1

    relay_id="$(extract_field "$log_file" "RelayId")"
    address="$(extract_field "$log_file" "Address")"
    logged_seed="$(extract_field "$log_file" "EpochSeed")"

    [[ "$relay_id" =~ ^[0-9a-fA-F]{64}$ ]] || die "relay $i log has no valid RelayId"
    [[ -n "$address" ]] || die "relay $i log has no Address"
    [[ "$logged_seed" == "$EPOCH_SEED" ]] || die "relay $i EpochSeed does not match"

    RELAY_IDS+=("$relay_id")
    RELAY_ADDRS+=("$address")
    echo "Relay $i READY  $relay_id"
done

TOPOLOGY="$(jq -n \
    --argjson epoch_id "$EPOCH_ID" \
    --arg epoch_seed "$EPOCH_SEED" \
    --arg rid1 "${RELAY_IDS[0]}" --arg addr1 "${RELAY_ADDRS[0]}" \
    --arg rid2 "${RELAY_IDS[1]}" --arg addr2 "${RELAY_ADDRS[1]}" \
    --arg rid3 "${RELAY_IDS[2]}" --arg addr3 "${RELAY_ADDRS[2]}" \
    --arg rid4 "${RELAY_IDS[3]}" --arg addr4 "${RELAY_ADDRS[3]}" \
    '{
        epoch_id: $epoch_id,
        epoch_seed: $epoch_seed,
        relays: [
            {relay_id: $rid1, address: $addr1},
            {relay_id: $rid2, address: $addr2},
            {relay_id: $rid3, address: $addr3},
            {relay_id: $rid4, address: $addr4}
        ]
    }')"

same_as_kept() {
    jq -e --argjson new "$TOPOLOGY" \
        '[.epoch_id, .epoch_seed, (.relays | map([.relay_id, .address]) | sort)]
            == ($new | [.epoch_id, .epoch_seed, (.relays | map([.relay_id, .address]) | sort)])' \
        "$OUT" > /dev/null
}

echo
if (( KEPT )) && same_as_kept; then
    echo "The relays are the same as before. $OUT is still valid, and nobody needs a new file."
else
    printf '%s\n' "$TOPOLOGY" > "$OUT"
    echo "Wrote $OUT"
    if (( KEPT )); then
        echo "WARNING: some relays are not the same as before. Everybody needs the new file."
    fi
fi
SUCCESS=1
jq . "$OUT"
echo
echo "Relays are still running:"
for i in $(seq 1 "$RELAY_COUNT"); do
    echo "  relay $i  pid ${STARTED_PIDS[$((i - 1))]}  log $LOG_DIR/unsigned-relay$i.log"
done
echo
echo "Load the unsigned topology with:"
if [[ -x "$CLIENT_BIN" ]]; then
    echo "  $CLIENT_BIN listen --unsigned-topology $OUT --mode echo"
    echo "  $CLIENT_BIN dial --unsigned-topology $OUT --peer <LISTENER_PEER_ID> --message \"hello\" --verify-echo"
else
    echo "  nym-blind listen --unsigned-topology $OUT --mode echo"
    echo "  nym-blind dial --unsigned-topology $OUT --peer <LISTENER_PEER_ID> --message \"hello\" --verify-echo"
fi
echo
echo "Stop only the relays started by this script with:"
echo "  kill ${STARTED_PIDS[*]}"
if [[ -n "$STORAGE_DIR" ]]; then
    echo
    echo "Start the same relays again with:"
    echo "  STORAGE_DIR=$(printf '%q' "$STORAGE_DIR") NYM_MODE=$NYM_MODE $ROOT/scripts/setup_unsigned_topology.sh"
fi

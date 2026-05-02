#!/usr/bin/env bash
# QA test: Reshare (key refresh)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJ_DIR="$(dirname "$SCRIPT_DIR")"
BIN="$PROJ_DIR/target/debug/dkls23ctl"

cd "$PROJ_DIR"

KEY_ID="qa-test-reshare"

# Cleanup
rm -rf .secrets /tmp/dkls23ctl

echo "=== Step 1: 2-of-2 Keygen ==="
"$BIN" keygen -t 2 -n 2 --key-id "$KEY_ID" --peer-id peerA > /tmp/rkA.out 2>/tmp/rkA.err &
"$BIN" keygen -t 2 -n 2 --key-id "$KEY_ID" --peer-id peerB > /tmp/rkB.out 2>/tmp/rkB.err &
wait

PK_BEFORE=$(cat /tmp/rkA.out)
echo "Pubkey before reshare: $PK_BEFORE"

rm -rf /tmp/dkls23ctl

echo "=== Step 2: Reshare 2-of-2 -> 2-of-3 ==="
"$BIN" reshare --key-id "$KEY_ID" --peer-id peerA -t 2 -n 3 > /tmp/rsA.out 2>/tmp/rsA.err &
"$BIN" reshare --key-id "$KEY_ID" --peer-id peerB -t 2 -n 3 > /tmp/rsB.out 2>/tmp/rsB.err &
"$BIN" reshare --key-id "$KEY_ID" --peer-id peerC -t 2 -n 3 > /tmp/rsC.out 2>/tmp/rsC.err &
wait

PK_AFTER=$(cat /tmp/rsA.out)
echo "Pubkey after reshare: $PK_AFTER"

if [ "$PK_BEFORE" != "$PK_AFTER" ]; then
    echo "FAIL: pubkey changed after reshare"
    exit 1
fi
echo "PASS: Pubkey unchanged"

echo ""
echo "=== All reshare QA tests passed ==="

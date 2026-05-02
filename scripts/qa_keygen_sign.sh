#!/usr/bin/env bash
# QA test: 2-of-3 distributed keygen, signing, verify
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJ_DIR="$(dirname "$SCRIPT_DIR")"
BIN="$PROJ_DIR/target/debug/dkls23ctl"

cd "$PROJ_DIR"

KEY_ID="qa-test-2of3"

# Cleanup
rm -rf .secrets /tmp/dkls23ctl

echo "=== QA: 2-of-3 Distributed Keygen ==="

# Run 3 instances simultaneously using a subshell
(
  "$BIN" keygen -t 2 -n 3 --key-id "$KEY_ID" --peer-id peer1 >/tmp/k1.out 2>/tmp/k1.err
) &
P1=$!
(
  "$BIN" keygen -t 2 -n 3 --key-id "$KEY_ID" --peer-id peer2 >/tmp/k2.out 2>/tmp/k2.err
) &
P2=$!
(
  "$BIN" keygen -t 2 -n 3 --key-id "$KEY_ID" --peer-id peer3 >/tmp/k3.out 2>/tmp/k3.err
) &
P3=$!

wait $P1 $P2 $P3

PK1=$(cat /tmp/k1.out)
PK2=$(cat /tmp/k2.out)
PK3=$(cat /tmp/k3.out)

echo "Peer1 pubkey: $PK1"
echo "Peer2 pubkey: $PK2"
echo "Peer3 pubkey: $PK3"

if [ "$PK1" != "$PK2" ] || [ "$PK1" != "$PK3" ]; then
    echo "FAIL: pubkey mismatch"
    exit 1
fi

PK_CMD=$("$BIN" pubkey --key-id "$KEY_ID")
if [ "$PK1" != "$PK_CMD" ]; then
    echo "FAIL: pubkey command mismatch"
    exit 1
fi
echo "PASS: Keygen"

# Clean for new discovery session
rm -rf /tmp/dkls23ctl

echo ""
echo "=== QA: 2-of-3 Signing ==="
MSG="Hello, DKLs23!"

(
  "$BIN" sign --key-id "$KEY_ID" --peer-id peer1 --msg "$MSG" >/tmp/s1.out 2>/tmp/s1.err
) &
S1=$!
(
  "$BIN" sign --key-id "$KEY_ID" --peer-id peer2 --msg "$MSG" >/tmp/s2.out 2>/tmp/s2.err
) &
S2=$!

wait $S1 $S2

SIG1=$(cat /tmp/s1.out)
SIG2=$(cat /tmp/s2.out)

echo "Sig1 len: ${#SIG1}"
echo "Sig2 len: ${#SIG2}"

if [ "$SIG1" != "$SIG2" ]; then
    echo "FAIL: signature mismatch between peers"
    exit 1
fi

# Verify
"$BIN" verify --key-id "$KEY_ID" --msg "$MSG" --signature "$SIG1"
echo "PASS: Signature verified"

# Wrong message should fail
if "$BIN" verify --key-id "$KEY_ID" --msg "wrong" --signature "$SIG1" 2>/dev/null; then
    echo "FAIL: verification should fail for wrong message"
    exit 1
fi
echo "PASS: Wrong message rejected"

echo ""
echo "=== All QA tests passed ==="

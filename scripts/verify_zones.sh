#!/usr/bin/env bash
set -euo pipefail
echo "[1/4] scanner-worker -> vulnerable-target HTTP reachable..."
docker exec scanner-worker curl -sS -o /dev/null --max-time 3 http://172.28.1.10:80

echo "[2/4] scanner-worker has NO default gateway (zero internet route)..."
if docker exec scanner-worker ip route | grep -q "^default"; then
  echo "FAIL: scanner-worker has internet default route!" && exit 1
fi

echo "[3/4] blue-worker CANNOT reach lab subnet 172.28.1.10..."
if docker exec blue-worker curl -sS -o /dev/null --max-time 2 http://172.28.1.10:80 2>/dev/null; then
  echo "FAIL: blue-worker reached lab target!" && exit 1
fi

echo "[4/4] remediator-worker has NO default gateway (zero internet route)..."
if docker exec remediator-worker ip route | grep -q "^default"; then
  echo "FAIL: remediator-worker has internet default route!" && exit 1
fi
echo "PASS: All 4 privilege-separated network zones verified!"

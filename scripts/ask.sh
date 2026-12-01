#!/usr/bin/env bash
# Ask the local model for a Wireshark display filter.
# Needs the server running (scripts/serve.sh). Usage: scripts/ask.sh "show all DNS traffic"
set -euo pipefail
PORT="${PLAINSHARK_PORT:-8081}"
QUERY="$*"
SYS="You translate a natural-language request into a single Wireshark display filter expression. Output ONLY the expression, on one line: no quotes, no explanation, no code fences."
payload=$(python3 -c 'import json,sys; print(json.dumps({"model":"x","temperature":0,"max_tokens":48,"messages":[{"role":"system","content":sys.argv[1]},{"role":"user","content":sys.argv[2]}]}))' "$SYS" "$QUERY")
curl -s "http://127.0.0.1:${PORT}/v1/chat/completions" -H 'Content-Type: application/json' -d "$payload" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["choices"][0]["message"]["content"].strip())'

#!/usr/bin/env bash
# Serve the offline fine-tuned model with llama.cpp (CPU, no GPU needed).
# Usage: scripts/serve.sh [path-to.gguf]
set -euo pipefail
MODEL="${1:-training/out/plainshark-ft-q4.gguf}"
PORT="${PLAINSHARK_PORT:-8081}"
echo "serving $MODEL on :$PORT  (Ctrl-C to stop)"
exec nix shell nixpkgs#llama-cpp --command \
  llama-server -m "$MODEL" --port "$PORT" --jinja -c 2048 --no-webui

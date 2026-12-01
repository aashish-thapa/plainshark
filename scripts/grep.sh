#!/usr/bin/env bash
# "grep a pcap in English": translate the query to a filter, then run it and
# show the matching packets. No copy-paste, no memorizing filter syntax.
# Usage: scripts/grep.sh <capture.pcap> "show me all DNS traffic"
set -euo pipefail
PCAP="$1"; shift
FILTER="$(scripts/ask.sh "$*")"
echo "# $* -> $FILTER" >&2
nix shell nixpkgs#wireshark-cli --command tshark -r "$PCAP" -Y "$FILTER"

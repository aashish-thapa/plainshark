"""Real training vocabulary from Wireshark's own field dictionary (`tshark -G
fields`) — the authoritative list of every display-filter field.

For each field we emit a pair mapping its human description (its protocol's name
+ the field's name) to its exact filter token, e.g.
  "Internet Protocol Version 4 / Time to Live" -> ip.ttl
This teaches the model real field spellings across hundreds of protocols.

HELD OUT: protocols in HELD_OUT are excluded entirely, so the `held-*` eval tasks
measure generalization to protocols the model was trained on nothing for.

    nix shell nixpkgs#wireshark-cli --command \
      bash -c '. .venv/bin/activate && python training/build_real_dataset.py'
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
from collections import defaultdict
from pathlib import Path

from plainshark.providers.openai_compat import system_prompt

TOOL = "wireshark-display-filter"
HELD_OUT = {"sctp", "rsvp"}  # must match the held-* eval tasks


def dump_fields():
    out = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True, check=True).stdout
    protocols: dict[str, str] = {}
    fields = []
    for line in out.splitlines():
        cols = line.split("\t")
        if cols[0] == "P" and len(cols) >= 3:
            protocols[cols[2]] = cols[1]  # abbrev -> name
        elif cols[0] == "F" and len(cols) >= 5:
            name, abbrev, _ftype, parent = cols[1], cols[2], cols[3], cols[4]
            fields.append((name, abbrev, parent))
    return protocols, fields


def build_pairs(protocols, fields, per_proto: int, cap: int, seed: int):
    rng = random.Random(seed)
    by_proto: dict[str, list] = defaultdict(list)
    for name, abbrev, parent in fields:
        top = abbrev.split(".")[0]
        if top in HELD_OUT or top.startswith("_ws") or "." not in abbrev:
            continue
        if not name or not name[0].isalnum():
            continue
        by_proto[top].append((name, abbrev, parent))

    pairs = []
    for top, items in by_proto.items():
        rng.shuffle(items)
        for name, abbrev, parent in items[:per_proto]:
            proto_name = protocols.get(parent, protocols.get(top, top))
            pairs.append((f"{proto_name} / {name}", abbrev))

    # dedup by NL, then cap for a bounded, broad set
    seen, deduped = set(), []
    for nl, filt in pairs:
        if nl.lower() not in seen:
            seen.add(nl.lower())
            deduped.append((nl, filt))
    rng.shuffle(deduped)
    return deduped[:cap]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="training/data/real.jsonl")
    ap.add_argument("--per-proto", type=int, default=12)
    ap.add_argument("--cap", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    protocols, fields = dump_fields()
    pairs = build_pairs(protocols, fields, args.per_proto, args.cap, args.seed)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for nl, filt in pairs:
            fh.write(json.dumps({"messages": [
                {"role": "system", "content": system_prompt(TOOL)},
                {"role": "user", "content": nl},
                {"role": "assistant", "content": filt},
            ]}) + "\n")
    protos = len({f.split(".")[0] for _, f in pairs})
    print(f"wrote {len(pairs)} real pairs across {protos} protocols to {out} "
          f"(held out: {sorted(HELD_OUT)})")


if __name__ == "__main__":
    main()

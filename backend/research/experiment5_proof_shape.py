"""Experiment 5: Merkle proof-shape attacks against legacy and strict verifiers.

For every batch size 2..64 and several leaf positions, construct forged
proofs and count how often each verifier accepts one as valid for the
anchored root:

  L  legacy    fold siblings to a root (the original auditor CLI)
  S  strict    root_from_indexed_proof: exact depth, positions, unpaired rule
  S+ strict    S plus the batch size anchored on-chain (logCount)

Attacks: phantom duplicated last leaf (CVE-2012-2459 shape), an internal
node presented as a leaf with a shortened proof, and a genuine proof
relabelled with another leaf position.

    python -m backend.research.experiment5_proof_shape --out docs/research-evaluation/raw/experiment5
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import random

from verify_proof import root_from_proof
from backend.core.blockchain.merkle import build_merkle_tree, generate_merkle_proof, root_from_indexed_proof


def digest(rng):
    return "0x" + bytes(rng.getrandbits(8) for _ in range(32)).hex()


def accepts(leaf, index, count, siblings, root, anchored_count):
    legacy = root_from_proof(leaf, siblings).lower() == root.lower()
    try:
        strict = root_from_indexed_proof(leaf, index, count, siblings).lower() == root.lower()
    except ValueError:
        strict = False
    return {"L": legacy, "S": strict, "S+": strict and count == anchored_count and index < anchored_count}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(2026)
    tally = {a: {"L": 0, "S": 0, "S+": 0, "attempts": 0} for a in ("phantom_leaf", "internal_node", "relabelled", "honest")}

    def add(attack, result):
        tally[attack]["attempts"] += 1
        for k, v in result.items():
            tally[attack][k] += v

    for n in range(2, 65):
        leaves = [digest(rng) for _ in range(n)]
        tree = build_merkle_tree(leaves)
        root = tree["root"]
        for index in sorted(set(rng.sample(range(n), min(n, 6)) + [n - 1])):
            add("honest", accepts(leaves[index], index, n, generate_merkle_proof(leaves, index), root, n))
            j = (index + 1 + rng.randrange(n - 1)) % n            # some other position
            add("relabelled", accepts(leaves[index], j, n, generate_merkle_proof(leaves, index), root, n))
        # Phantom: append a copy of the last leaf; prove it as leaf n of n+1.
        padded = leaves + [leaves[-1]]
        if build_merkle_tree(padded)["root"] == root:            # only odd sizes collide
            add("phantom_leaf", accepts(padded[n], n, n + 1, generate_merkle_proof(padded, n), root, n))
        # Internal node of level 1..top-1 posing as a leaf with the upper part of its path.
        for level in range(1, len(tree["levels"]) - 1):
            nodes = tree["levels"][level]
            k = rng.randrange(len(nodes))
            upper = generate_merkle_proof(nodes, k)
            add("internal_node", accepts(nodes[k], k, n, upper, root, n))
    (args.out / "summary.json").write_text(json.dumps(tally, indent=2))
    for attack, t in tally.items():
        print(f"{attack:14} attempts={t['attempts']:4}  legacy={t['L']:4}  strict={t['S']:4}  strict+count={t['S+']:4}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

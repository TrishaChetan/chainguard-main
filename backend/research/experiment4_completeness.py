"""Experiment 4: audit-log completeness (deletion, reordering, truncation).

Builds real AuditLogStore logs, anchors Merkle batches of 10 into an external
"chain" table (root + count) that the storage attacker cannot modify, applies
eight attacks, lets the operator anchor whatever is pending afterwards, then
asks four verifiers whether the history was tampered with:

  V1 proofs     each surviving record's Merkle proof against its anchored root
  V2 inventory  each local batch recomputed and compared with its anchored
                root and count (the prior ChainGuard auditor)
  V3 chain      metadata.log_chain continuity over the stored log
  V4 chain+head V3 plus a (sequence, hash) head pinned before the attack

    python -m backend.research.experiment4_completeness --out docs/research-evaluation/raw/experiment4
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import random
import tempfile

from backend.core.blockchain import log_chain
from backend.core.blockchain.audit_log import AuditLogStore, hash_record
from backend.core.blockchain.merkle import build_merkle_tree, generate_merkle_proof, root_from_indexed_proof
from backend.core.blockchain.tests.test_audit_log import sample_record

BATCH = 10
PENDING = 5
ATTACKS = ["none", "edit_anchored", "delete_anchored", "delete_batch", "delete_first_batch",
           "delete_pending", "reorder_pending", "relink_pending_suffix", "truncate_last_batch"]
VERIFIERS = ["V1_proofs", "V2_inventory", "V3_chain", "V4_chain_head"]


def anchor(records, batches, chain, start):
    """Anchor full batches of records[start:]; returns the new start."""
    while len(records) - start >= BATCH:
        members = records[start:start + BATCH]
        leaves = [hash_record(r) for r in members]
        root = build_merkle_tree(leaves)["root"]
        batch_id = f"batch:{len(chain)}:{root}"
        chain[batch_id] = {"root": root, "count": len(members)}
        batches.append({"batch_id": batch_id, "action_ids": [r["action_id"] for r in members]})
        start += BATCH
    return start


def verify(records, batches, chain, head):
    by_id = {r["action_id"]: r for r in records}
    v1 = False
    member_of = {aid: (b, i) for b in batches for i, aid in enumerate(b["action_ids"])}
    for record in records:
        if record["action_id"] not in member_of:
            continue
        batch, _ = member_of[record["action_id"]]
        members = [by_id[a] for a in batch["action_ids"] if a in by_id]
        leaves = [hash_record(r) for r in members]
        index = [m["action_id"] for m in members].index(record["action_id"])
        try:
            root = root_from_indexed_proof(leaves[index], index, len(leaves), generate_merkle_proof(leaves, index))
        except ValueError:
            v1 = True
            continue
        # A proof is built from the surviving members, as a server would serve it.
        v1 |= root != chain[batch["batch_id"]]["root"] and len(leaves) == chain[batch["batch_id"]]["count"]
    v2 = False
    for batch in batches:
        members = [by_id.get(a) for a in batch["action_ids"]]
        if any(m is None for m in members):
            v2 = True
            continue
        anchored = chain[batch["batch_id"]]
        v2 |= build_merkle_tree([hash_record(m) for m in members])["root"] != anchored["root"] \
            or len(members) != anchored["count"]
    v3 = not log_chain.verify_chain(records, hash_record, positional=True)["ok"]
    v4 = not log_chain.verify_chain(records, hash_record, positional=True, expected_head=head)["ok"]
    return {"V1_proofs": v1, "V2_inventory": v2, "V3_chain": v3, "V4_chain_head": v4}


def build_log(size, folder):
    """A real hash-chained log written through AuditLogStore."""
    store = AuditLogStore(Path(folder) / f"log-{size}.jsonl")
    for i in range(size + PENDING):
        store.append(sample_record(action_id=f"audit:{i}"))
    return store.list_records()


def trial(log, attack, rng):
    records = json.loads(json.dumps(log))
    batches, chain = [], {}
    start = anchor(records, batches, chain, 0)          # size records anchored, PENDING pending
    head = log_chain.chain_head(records, hash_record)   # auditor pins the head
    anchored_count = start
    n_batches = len(batches)
    r = [dict(x) for x in records]

    if attack == "edit_anchored":
        i = rng.randrange(anchored_count)
        r[i] = {**r[i], "target": "attacker-edited"}
    elif attack == "delete_anchored":
        i = rng.randrange(anchored_count)
        removed = r.pop(i)["action_id"]
        for b in batches:                                # attacker also edits local metadata
            b["action_ids"] = [a for a in b["action_ids"] if a != removed]
    elif attack == "delete_batch":
        k = rng.randrange(1, n_batches - 1)
        ids = set(batches[k]["action_ids"])
        r = [x for x in r if x["action_id"] not in ids]
        del batches[k]
    elif attack == "delete_first_batch":
        ids = set(batches[0]["action_ids"])
        r = [x for x in r if x["action_id"] not in ids]
        del batches[0]
    elif attack == "delete_pending":
        r.pop(anchored_count + rng.randrange(PENDING))
    elif attack == "reorder_pending":
        i = anchored_count + rng.randrange(PENDING - 1)
        r[i], r[i + 1] = r[i + 1], r[i]
    elif attack == "relink_pending_suffix":
        i = anchored_count + rng.randrange(PENDING)
        r.pop(i)
        for j in range(i, len(r)):                      # recompute every later link consistently
            r[j] = {**r[j], "metadata": {**r[j]["metadata"],
                                         "log_chain": log_chain.link_for(r[:j], hash_record)}}
    elif attack == "truncate_last_batch":
        ids = set(batches[-1]["action_ids"]) | {x["action_id"] for x in r[anchored_count:]}
        r = [x for x in r if x["action_id"] not in ids]
        del batches[-1]

    if attack != "truncate_last_batch":
        # The operator later anchors whatever is pending, in its tampered form.
        pending = [x for x in r if all(x["action_id"] not in b["action_ids"] for b in batches)]
        offset = len(r) - len(pending)
        anchor(r, batches, chain, offset)
        tail = r[offset + (len(pending) // BATCH) * BATCH:]
        if tail:                                         # seal a final partial batch
            leaves = [hash_record(x) for x in tail]
            root = build_merkle_tree(leaves)["root"]
            chain[f"batch:final:{root}"] = {"root": root, "count": len(tail)}
            batches.append({"batch_id": f"batch:final:{root}", "action_ids": [x["action_id"] for x in tail]})
    return verify(r, batches, chain, head)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=20)
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(prefix="exp4-") as folder:
        for size in (100, 500, 2000):
            log = build_log(size, folder)
            for attack in ATTACKS:
                rng = random.Random(f"{size}:{attack}")
                for t in range(args.trials):
                    result = trial(log, attack, rng)
                    rows.append({"size": size, "attack": attack, "trial": t, **result})
    with open(args.out / "trials.csv", "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary = {}
    for attack in ATTACKS:
        subset = [r for r in rows if r["attack"] == attack]
        summary[attack] = {v: {"detected": sum(r[v] for r in subset), "trials": len(subset)} for v in VERIFIERS}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2))
    for attack, result in summary.items():
        print(f"{attack:24}", "  ".join(f"{v}={result[v]['detected']}/{result[v]['trials']}" for v in VERIFIERS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

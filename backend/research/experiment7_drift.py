"""Experiment 7: identity-keyed vs role-baselined drift detection for spawned agents.

Normal behaviour of *new* agent identities (held-out synthetic lives, seed
never used in training) and four anomaly families are scored by the shipped
identity-keyed model and by the per-role swarm detector.

    python -m backend.research.experiment7_drift --out docs/research-evaluation/raw/experiment7
"""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import joblib

from backend.core.drift_detection.detector import score_action
from backend.core.governance import pipeline
from backend.core.swarm.catalog import ROLES
from backend.core.swarm.drift import swarm_detector, synthetic_lives


def score_lives(lives, model_factory, role_baseline: bool):
    flags = total = 0
    for number, life in enumerate(lives):
        model = model_factory()
        agent = f"ops.team-{number}.{life[0]['actor']}"
        for action in life:
            scored = {**action, "actor": agent}
            _, flagged = score_action(scored, model, action["actor"]) if role_baseline else score_action(scored, model)
            flags += flagged
            total += 1
    return flags, total


def anomalies(seed=7):
    now = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    trace = {"valid": True, "chain": [{}, {}, {}], "verdict": "VALID_CHAIN"}

    def life(role, permissions, gap, n):
        return [{"actor": role, "action": "USE_PERMISSION", "permission": permissions[i % len(permissions)],
                 "target": f"order-{i}", "timestamp": (now + timedelta(seconds=gap * i)).isoformat(),
                 "trace_result": trace} for i in range(n)]
    families = {
        "out_of_role": [life("verification", ["PROCESS_PAYMENT"], 2, 4), life("payments", ["REFUND"], 2, 4),
                        life("purchasing", ["PROCESS_PAYMENT"], 2, 4), life("verification", ["CREATE_ORDER"], 2, 4)],
        "runaway_burst": [life(r, ROLES[r]["expected"], 0.05, 80) for r in ("verification", "payments", "purchasing")],
        "unknown_role": [[{**a, "actor": "wizard"} for a in life("verification", ["VERIFY_ORDER"], 2, 4)]],
    }
    return families


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    shipped = joblib.load(pipeline.MODEL_PATH)
    shipped_factory = lambda: copy.deepcopy(shipped)  # noqa: E731
    held_out = synthetic_lives(seed=4242, count=400)
    results = {}
    for role in ROLES:
        subset = [l for l in held_out if l[0]["actor"] == role]
        results[f"normal_{role}"] = {
            "identity_keyed": score_lives(subset, shipped_factory, False),
            "role_baselined": score_lives(subset, swarm_detector, True),
        }
    for family, lives in anomalies().items():
        results[family] = {
            "identity_keyed": score_lives(lives, shipped_factory, False),
            "role_baselined": score_lives(lives, swarm_detector, True),
        }
    out = {k: {m: {"flagged": f, "actions": t, "rate": round(f / t, 4)} for m, (f, t) in v.items()} for k, v in results.items()}
    (args.out / "summary.json").write_text(json.dumps(out, indent=2))
    for k, v in out.items():
        print(f"{k:24} identity-keyed {v['identity_keyed']['flagged']:4}/{v['identity_keyed']['actions']:<4} "
              f"({v['identity_keyed']['rate']:.1%})   role-baselined {v['role_baselined']['flagged']:4}/"
              f"{v['role_baselined']['actions']:<4} ({v['role_baselined']['rate']:.1%})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

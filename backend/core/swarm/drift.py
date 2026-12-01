"""Role-baselined drift model for swarms of agents spawned at runtime.

The project's shipped model knows four named agents. A swarm's agents are new
identities, so each is scored as its root-registered *role* (coordinator,
verification, purchasing, payments) with its own history driving the
temporal features. This module trains that model on synthetic normal role
behaviour (all hours, swarm pace, delegation depths 1-5), calibrates the
threshold on held-out normals, and adds explicit rules for the signals a
normal-only Isolation Forest cannot learn.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import lru_cache
import math
import random

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from backend.core.drift_detection.detector import TrainedDetector, _frame
from backend.core.drift_detection.features import CATEGORICAL_FEATURES, FEATURE_COLUMNS, extract_features

from .catalog import ROLES

FALSE_ALARM_QUANTILE = 0.97
HARD_RULES = (
    ("role_scope_deviation", 0.5),   # using a permission outside the declared role
    ("burst_rate", 10.0),            # more than 50 actions in 5 minutes from one agent
)
PROFILES = {role: {"expected_role_permissions": spec["expected"]} for role, spec in ROLES.items()}


def _quick(rng):
    """Gap between actions in the same turn: often the same timestamp."""
    return timedelta(seconds=0 if rng.random() < 0.35 else rng.uniform(0.0, 1.5))


def _between_turns(rng):
    return timedelta(seconds=math.exp(rng.uniform(math.log(0.3), math.log(90))))


def synthetic_lives(seed: int, count: int) -> list[list[dict]]:
    """Normal behaviour as the runtime produces it: one action list per agent lifetime.

    Turns hold 1-4 actions fired back to back; turns are seconds apart. A hire
    is a CREATE_AGENT request followed by one governed hand-off per permission,
    sometimes resubmitted once after a REVIEW.
    """
    rng = random.Random(seed)
    lives = []
    for index in range(count):
        role = rng.choice(list(ROLES))
        depth = rng.randint(0, 4)
        trace = {"valid": True, "chain": [{}] * (depth + 1), "verdict": "VALID_CHAIN"}
        when = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(days=rng.randint(0, 90),
                                                                       seconds=rng.uniform(0, 86400))
        turns = []
        if role == "coordinator":
            hires = []
            for hire in range(rng.randint(1, 4)):
                child = f"team-{index}-{hire}"
                hires.append(("USE_PERMISSION", "CREATE_AGENT", child))
                expected = ROLES["coordinator"]["expected"]
                chosen = sorted(rng.sample(expected, rng.randint(1, len(expected))), key=expected.index)
                for permission in chosen:
                    hires.append((f"DELEGATE_{permission}", permission, child))
                    if rng.random() < 0.05:
                        hires.append((f"DELEGATE_{permission}", permission, child))
            turns.append(hires)
            for _ in range(rng.randint(0, 3)):
                turns.append([("USE_PERMISSION", rng.choice(ROLES["coordinator"]["expected"][1:]),
                               f"order-{rng.randint(1, 500)}") for _ in range(rng.randint(1, 3))])
            if rng.random() < 0.3:      # replacing a sub-agent later on
                child = f"team-{index}-r"
                turns.append([("USE_PERMISSION", "CREATE_AGENT", child)] +
                             [(f"DELEGATE_{p}", p, child) for p in rng.sample(ROLES["coordinator"]["expected"], 2)])
        else:
            expected = ROLES[role]["expected"]
            work = [p for p in expected if p != "READ_CATALOG"] or expected
            pending = rng.randint(1, 16)
            first = True
            while pending > 0:
                size = min(pending, rng.randint(1, 3))
                turn = [("USE_PERMISSION", rng.choice(work), f"order-{rng.randint(1, 500)}") for _ in range(size)]
                if first and "READ_CATALOG" in expected:
                    turn.insert(0, ("USE_PERMISSION", "READ_CATALOG", f"order-{rng.randint(1, 500)}"))
                first = False
                turns.append(turn)
                pending -= size
        life = []
        for turn in turns:
            when += _between_turns(rng)
            for number, (action, permission, target) in enumerate(turn):
                if number:
                    when += _quick(rng)
                life.append({"actor": role, "action": action, "permission": permission, "target": target,
                             "timestamp": when.isoformat(), "trace_result": trace})
        lives.append(life)
    return lives


def _features(lives):
    rows = []
    for life in lives:
        history = []
        for action in life:
            rows.append(extract_features(action, {"events": history, "profile": PROFILES[action["actor"]]},
                                         action["trace_result"]))
            history.append(action)
    return rows


class RoleForests:
    """One Isolation Forest per role, each with its own calibrated threshold.

    A coordinator's burst of hand-offs and a verifier's steady checks have very
    different "normal"; one global threshold flags one or misses the other.
    decision_function is shifted per role so a shared threshold of 0 applies.
    """

    def __init__(self, forests: dict):
        self.forests = forests          # role -> (pipeline, threshold)
        self._actor = FEATURE_COLUMNS.index("actor")

    def decision_function(self, frame):
        scores = []
        for row in frame:
            fitted = self.forests.get(row[self._actor])
            if fitted is None:
                scores.append(-1.0)     # an unknown role is maximally anomalous
                continue
            pipeline, threshold = fitted
            scores.append(float(pipeline.decision_function(np.asarray([row], dtype=object))[0]) + threshold)
        return np.asarray(scores)


def _forest(seed, rows):
    preprocess = ColumnTransformer(
        [("categorical", OneHotEncoder(handle_unknown="ignore", sparse_output=False), list(range(len(CATEGORICAL_FEATURES)))),
         ("numeric", StandardScaler(), list(range(len(CATEGORICAL_FEATURES), len(FEATURE_COLUMNS))))],
        remainder="drop")
    return Pipeline([("preprocess", preprocess), ("isolation_forest", IsolationForest(
        n_estimators=150, contamination="auto", random_state=seed, n_jobs=1))]).fit(_frame(rows))


@lru_cache(maxsize=4)
def _fitted(seed: int) -> RoleForests:
    training, validation = synthetic_lives(seed, 1600), synthetic_lives(seed + 1, 800)
    forests = {}
    for role in ROLES:
        pipeline = _forest(seed, _features([life for life in training if life and life[0]["actor"] == role]))
        held_out = -pipeline.decision_function(_frame(_features(
            [life for life in validation if life and life[0]["actor"] == role])))
        forests[role] = (pipeline, float(np.quantile(held_out, FALSE_ALARM_QUANTILE)))
    return RoleForests(forests)


def swarm_detector(seed: int = 11) -> TrainedDetector:
    """A fresh detector (empty histories) sharing one set of fitted forests per seed."""
    return TrainedDetector(pipeline=_fitted(seed), profiles=PROFILES, threshold=0.0, hard_rules=HARD_RULES)

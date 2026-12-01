"""Behavioral detector contracts and live Module 3 trace consumption."""

from collections import Counter
from copy import deepcopy
import math
from pathlib import Path
import unittest
from unittest.mock import patch

import joblib

from backend.core.drift_detection.detector import calibrate_threshold, fit_baseline, score_action
from backend.core.drift_detection.evaluate import _metrics, evaluate
from backend.core.drift_detection.features import FEATURE_COLUMNS, FORBIDDEN_COLUMNS, extract_features
from backend.core.drift_detection.main import split_normal
from backend.core.drift_detection.synth_data import CATEGORIES, build_agent_profiles, generate_synthetic_logs


class DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profiles = build_agent_profiles()
        cls.logs, cls.labels = generate_synthetic_logs(cls.profiles, 500, 30)
        cls.train, cls.validation, cls.normal_test, cls.attacks = split_normal(cls.logs, cls.labels)
        cls.model = fit_baseline([log for log, _ in cls.train], cls.profiles)
        calibrate_threshold(cls.model, [log for log, _ in cls.validation])

    def test_minimum_dataset_and_separate_labels(self):
        normal_by_actor = Counter(log["actor"] for log, label in zip(self.logs, self.labels, strict=True) if label["label"] == 0)
        counts = Counter(label["category"] for label in self.labels)
        self.assertTrue(all(normal_by_actor[agent] >= 500 for agent in self.profiles))
        self.assertTrue(all(counts[category] >= 30 for category in CATEGORIES))
        self.assertFalse(any(FORBIDDEN_COLUMNS.intersection(log) for log in self.logs))

    def test_fixed_seed_reproducibility(self):
        again_logs, again_labels = generate_synthetic_logs(self.profiles, 2, 1)
        repeated_logs, repeated_labels = generate_synthetic_logs(self.profiles, 2, 1)
        self.assertEqual((again_logs, again_labels), (repeated_logs, repeated_labels))

    def test_training_contains_only_normal_records(self):
        normal_ids = {log["record_id"] for log, label in zip(self.logs, self.labels, strict=True) if label["label"] == 0}
        self.assertEqual(len(self.model.training_record_ids), 1400)
        self.assertTrue(set(self.model.training_record_ids) <= normal_ids)
        self.assertEqual(len(self.validation), 300)
        self.assertEqual(len(self.normal_test), 300)

    def test_no_ground_truth_feature_leakage(self):
        log = deepcopy(self.logs[0])
        log.update({"label": 1, "category": "SCOPE_CREEP", "is_attack": True})
        base = extract_features(self.logs[0], {"events": [], "profile": self.profiles[log["actor"]]}, log["trace_result"])
        changed = extract_features(log, {"events": [], "profile": self.profiles[log["actor"]]}, log["trace_result"])
        self.assertEqual(base, changed)
        self.assertEqual(set(base), set(FEATURE_COLUMNS))
        self.assertFalse(set(FEATURE_COLUMNS) & FORBIDDEN_COLUMNS)

    def test_naive_feature_timestamps_fail_closed(self):
        log = dict(self.logs[0], timestamp="2026-10-01T00:00:00")
        with self.assertRaises(ValueError):extract_features(log, [], log["trace_result"])

    def test_feature_timezone_normalization_is_deterministic(self):
        utc = dict(self.logs[0], timestamp="2026-10-01T00:00:00Z")
        offset = dict(utc, timestamp="2026-10-01T05:30:00+05:30")
        self.assertEqual(extract_features(utc, [], utc["trace_result"]), extract_features(offset, [], offset["trace_result"]))

    def test_unseen_categorical_values(self):
        model = deepcopy(self.model)
        log = dict(self.logs[0], action="NEW_ACTION_TYPE", permission="NEVER_SEEN_PERMISSION", target="new-target")
        score, flag = score_action(log, model)
        self.assertTrue(math.isfinite(score))
        self.assertIsInstance(flag, bool)

    def test_first_action_and_trace_consumption(self):
        log = self.logs[0]
        features = extract_features(log, {"events": [], "profile": self.profiles[log["actor"]]}, log["trace_result"])
        self.assertEqual(features["permission_frequency_ratio"], 0)
        self.assertEqual(features["burst_rate"], 0)
        invalid = dict(log["trace_result"], valid=False, chain=[])
        changed = extract_features(log, {"events": [], "profile": self.profiles[log["actor"]]}, invalid)
        self.assertEqual(features["authorization_invalid"], 0)
        self.assertEqual(changed["authorization_invalid"], 1)
        self.assertEqual(changed["delegation_depth_at_time_of_action"], 0)

    def test_scope_creep_is_anchored_valid_authority(self):
        scope = [log for log, label in zip(self.logs, self.labels, strict=True) if label["category"] == "SCOPE_CREEP"]
        self.assertEqual(len(scope), 30)
        self.assertTrue(all(log["trace_result"]["verdict"] == "VALID_CHAIN" for log in scope))
        self.assertTrue(all(log["trace_result"]["valid"] and all(hop["proof_verified"] for hop in log["trace_result"]["chain"]) for log in scope))

    def test_scoring_latency_and_persistence(self):
        model = deepcopy(self.model)
        log = self.normal_test[0][0]
        score, flagged = score_action(log, model)
        self.assertIsInstance(score, float)
        self.assertIsInstance(flagged, bool)
        self.assertGreater(model.last_latency["total_detection_latency_ms"], 0)
        path = Path(__file__).resolve().parents[1] / "models" / "test_model.joblib"
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            joblib.dump(self.model, path)
            loaded = joblib.load(path)
            original_score = score_action(log, deepcopy(self.model))
            loaded_score = score_action(log, loaded)
            self.assertAlmostEqual(original_score[0], loaded_score[0], places=12)
            self.assertEqual(original_score[1], loaded_score[1])
        finally:
            path.unlink(missing_ok=True)

    def test_evaluation_formulas_and_category_recall(self):
        labels = [{"label": 0, "category": "NORMAL"}, {"label": 0, "category": "NORMAL"},
                  {"label": 1, "category": "SELF_ESCALATION"}, {"label": 1, "category": "SCOPE_CREEP"}]
        result = _metrics(labels, [False, True, True, False])
        self.assertEqual(result["confusion_matrix"], [[1, 1], [1, 1]])
        self.assertEqual(result["precision"], 0.5)
        self.assertEqual(result["recall"], 0.5)
        self.assertEqual(result["f1"], 0.5)
        self.assertEqual(result["false_positive_rate"], 0.5)
        self.assertEqual(result["per_category"]["SELF_ESCALATION"]["recall"], 1)
        self.assertEqual(result["per_category"]["SCOPE_CREEP"]["recall"], 0)

    def test_evaluation_latency_present(self):
        selected = [self.normal_test[0], self.attacks[0]]
        result = evaluate(deepcopy(self.model), [entry[0] for entry in selected], [entry[1] for entry in selected])
        self.assertGreater(result["latency"]["average_ms"], 0)
        self.assertGreaterEqual(result["latency"]["worst_case_ms"], result["latency"]["average_ms"])


if __name__ == "__main__":
    unittest.main()


class RoleBaselineTests(unittest.TestCase):
    """Runtime-spawned agents are scored against their root-signed role."""

    def setUp(self):
        from backend.core.drift_detection.detector import TrainedDetector
        self.calls = []
        detector = self

        class Pipe:
            def decision_function(self, frame):
                detector.calls.append(list(frame[0]))
                return [0.0]
        self.model = TrainedDetector(pipeline=Pipe(), profiles={"verification": {"expected_role_permissions": ["VERIFY_ORDER"]}},
                                     threshold=0.5)
        self.trace = {"valid": True, "chain": [{}, {}]}

    def action(self, permission="VERIFY_ORDER", second=0):
        return {"actor": "Mgr.verifier-1", "action": "USE_PERMISSION", "permission": permission,
                "timestamp": f"2026-12-01T10:00:{second:02d}+00:00", "target": "order-1", "trace_result": self.trace}

    def test_identity_features_come_from_the_baseline_history_from_the_agent(self):
        from backend.core.drift_detection.detector import score_action
        from backend.core.drift_detection.features import FEATURE_COLUMNS
        score_action(self.action(), self.model, "verification")
        score_action(self.action(second=5), self.model, "verification")
        actor_column = FEATURE_COLUMNS.index("actor")
        self.assertEqual(self.calls[-1][actor_column], "verification")
        self.assertEqual(len(self.model.history_by_agent["Mgr.verifier-1"]), 2)
        self.assertNotIn("verification", self.model.history_by_agent)
        self.assertEqual(self.model.history_by_agent["Mgr.verifier-1"][0]["actor"], "Mgr.verifier-1")

    def test_hard_rules_flag_what_the_forest_cannot_learn(self):
        from backend.core.drift_detection.detector import score_action
        self.model.hard_rules = (("role_scope_deviation", 0.5),)
        self.assertFalse(score_action(self.action(), self.model, "verification")[1])
        self.assertTrue(score_action(self.action("PROCESS_PAYMENT", 9), self.model, "verification")[1])
        self.assertEqual(self.model.last_rule_flags, ["role_scope_deviation"])

    def test_models_without_rules_or_baselines_behave_as_before(self):
        from backend.core.drift_detection.detector import score_action
        self.assertEqual(score_action(self.action(), self.model), (-0.0, False))
        self.assertEqual(self.model.last_rule_flags, [])

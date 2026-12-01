"""Circuit breaker: probing, drifting or runaway agents are quarantined until ROOT releases them."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from backend.core.authorization.authentication import AuthenticationError, sign_request
from backend.core.authorization.demo_identity import DemoIdentity
from backend.core.blockchain.evidence import EvidenceError
from backend.core.governance.circuit_breaker import CircuitBreaker, Policy, RELEASE_OPERATION


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class CircuitBreakerUnitTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.clock = Clock()
        self.policy = Policy(block_limit=3, review_limit=4, window_seconds=600, rate_limit=10, rate_window_seconds=60)
        self.breaker = CircuitBreaker(Path(self.folder.name) / "breaker.json", self.policy, clock=self.clock)
        self.identity = DemoIdentity()
        self.addCleanup(self.identity.close)

    def observe(self, agent, decision, times=1, step=1.0):
        for _ in range(times):
            status = self.breaker.observe(agent, decision)
            self.clock.now += step
        return status

    def release(self, agent, signer="ROOT_AUTHORIZER"):
        envelope = self.identity.credentials(signer, RELEASE_OPERATION, {"agent_id": agent})
        return self.breaker.release(agent, authentication=envelope["authentication"], verifier=self.identity.verifier)

    def test_repeated_blocks_trip_the_breaker(self):
        self.assertFalse(self.observe("Agent_D", "BLOCK", 2)["quarantined"])
        status = self.observe("Agent_D", "BLOCK")
        self.assertTrue(status["quarantined"])
        self.assertEqual(status["quarantine"]["trigger"], "BLOCK_LIMIT")
        self.assertIn("3 BLOCK verdicts", status["quarantine"]["reason"])
        self.assertTrue(self.breaker.status("Agent_D")["quarantined"])
        self.assertFalse(self.breaker.status("Agent_B")["quarantined"])   # per agent

    def test_old_events_fall_out_of_the_window(self):
        self.observe("Agent_D", "BLOCK", 2)
        self.clock.now += 601
        self.assertFalse(self.observe("Agent_D", "BLOCK")["quarantined"])
        self.assertEqual(self.breaker.status("Agent_D")["recent"]["block"], 1)

    def test_sustained_reviews_trip_the_breaker(self):
        self.assertFalse(self.observe("Agent_B", "REVIEW", 3)["quarantined"])
        status = self.observe("Agent_B", "REVIEW")
        self.assertEqual(status["quarantine"]["trigger"], "REVIEW_LIMIT")

    def test_runaway_rate_trips_even_when_every_action_is_allowed(self):
        self.assertFalse(self.observe("Agent_B", "ALLOW", 9, step=0.5)["quarantined"])
        status = self.observe("Agent_B", "ALLOW", step=0.5)
        self.assertEqual(status["quarantine"]["trigger"], "RATE_LIMIT")

    def test_steady_legitimate_traffic_never_trips(self):
        status = self.observe("Agent_B", "ALLOW", 200, step=7.0)   # ~8.5/min, under 10/min
        self.assertFalse(status["quarantined"])

    def test_quarantine_does_not_expire_on_its_own(self):
        self.observe("Agent_D", "BLOCK", 3)
        self.clock.now += 10 * 86400
        self.assertTrue(self.breaker.status("Agent_D")["quarantined"])

    def test_only_a_root_signed_request_releases(self):
        self.observe("Agent_D", "BLOCK", 3)
        with self.assertRaisesRegex(AuthenticationError, "AUTHENTICATION_REQUIRED"):
            self.breaker.release("Agent_D", authentication=None, verifier=self.identity.verifier)
        with self.assertRaisesRegex(AuthenticationError, "BINDING_MISMATCH"):
            self.release("Agent_D", signer="Agent_D")                       # agent cannot free itself
        for impostor in ("Agent_A", "Agent_D"):                             # ...even claiming to be root
            forged = sign_request(self.identity.accounts[impostor], self.identity.verifier.domain,
                                  "ROOT_AUTHORIZER", RELEASE_OPERATION, {"agent_id": "Agent_D"})
            with self.assertRaisesRegex(AuthenticationError, "INVALID_IDENTITY_SIGNATURE"):
                self.breaker.release("Agent_D", authentication=forged, verifier=self.identity.verifier)
        envelope = self.identity.credentials("ROOT_AUTHORIZER", RELEASE_OPERATION, {"agent_id": "Agent_B"})
        with self.assertRaisesRegex(AuthenticationError, "BINDING_MISMATCH"):
            self.breaker.release("Agent_D", authentication=envelope["authentication"],
                                 verifier=self.identity.verifier)          # signed for another agent
        self.assertTrue(self.breaker.status("Agent_D")["quarantined"])

        result = self.release("Agent_D")
        self.assertFalse(result["quarantined"])
        self.assertEqual(result["released"]["trigger"], "BLOCK_LIMIT")
        self.assertEqual(result["recent"]["block"], 0)                     # window cleared
        self.assertFalse(self.observe("Agent_D", "BLOCK")["quarantined"])  # one more is not a trip

    def test_release_cannot_be_replayed(self):
        self.observe("Agent_D", "BLOCK", 3)
        envelope = self.identity.credentials("ROOT_AUTHORIZER", RELEASE_OPERATION, {"agent_id": "Agent_D"})
        self.breaker.release("Agent_D", authentication=envelope["authentication"], verifier=self.identity.verifier)
        self.observe("Agent_D", "BLOCK", 3)
        with self.assertRaisesRegex(AuthenticationError, "REPLAYED"):
            self.breaker.release("Agent_D", authentication=envelope["authentication"], verifier=self.identity.verifier)
        self.assertTrue(self.breaker.status("Agent_D")["quarantined"])

    def test_releasing_an_agent_that_is_not_quarantined(self):
        with self.assertRaises(LookupError):
            self.release("Agent_B")

    def test_corrupt_state_fails_closed(self):
        self.observe("Agent_D", "BLOCK", 3)
        for corrupt in ("{", '{"version": 1, "agents": []}', '{"version": 2, "agents": {}}',
                        '{"version": 1, "agents": {"Agent_D": {"events": [[1, "MAYBE"]]}}}'):
            self.breaker.path.write_text(corrupt, encoding="utf-8")
            with self.assertRaisesRegex(EvidenceError, "CIRCUIT_BREAKER_STATE_CORRUPT"):
                self.breaker.status("Agent_D")
            with self.assertRaisesRegex(EvidenceError, "CIRCUIT_BREAKER_STATE_CORRUPT"):
                self.breaker.observe("Agent_D", "ALLOW")

    def test_list_and_unknown_decisions(self):
        self.observe("Agent_D", "BLOCK", 3)
        self.assertEqual([a["agent_id"] for a in self.breaker.quarantined()], ["Agent_D"])
        with self.assertRaises(ValueError):
            self.breaker.observe("Agent_B", "MAYBE")

    def test_policy_from_environment(self):
        with patch.dict("os.environ", {"CHAINGUARD_BREAKER_BLOCK_LIMIT": "5", "CHAINGUARD_BREAKER_RATE_LIMIT": "0",
                                      "CHAINGUARD_BREAKER_WINDOW_SECONDS": "abc"}):
            policy = Policy.from_env()
        self.assertEqual((policy.block_limit, policy.rate_limit, policy.window_seconds), (5, 60, 900))


class CircuitBreakerPipelineTests(unittest.TestCase):
    """End-to-end through the real pipeline (run under backend.testing.run_regression)."""

    @classmethod
    def setUpClass(cls):
        from backend.core.governance import pipeline
        from backend.core.governance.main import load_scenarios
        cls.pipeline = pipeline
        cls.scenarios = load_scenarios()
        pipeline.prepare_runtime()

    def action(self, category):
        return next(a for name, _, a in self.scenarios if name == category)

    def test_quarantined_agent_is_blocked_despite_valid_authority_then_released(self):
        from fastapi.testclient import TestClient
        from backend.api.main import app
        from backend.core.blockchain.audit_log import AuditLogStore
        from backend.core.blockchain.batch_manager import BatchManager
        from backend.testing.signed_requests import fixture_identity, run_signed_pipeline

        with tempfile.TemporaryDirectory() as folder:
            store = AuditLogStore(Path(folder) / "audit.jsonl")
            breaker = CircuitBreaker(Path(folder) / "breaker.json", Policy(block_limit=2))
            with patch.object(self.pipeline, "AUDIT_LOG_STORE", store), \
                    patch.object(self.pipeline, "AUDIT_BATCH_MANAGER", BatchManager(store, Path(folder) / "b.json")), \
                    patch.object(self.pipeline, "CIRCUIT_BREAKER", breaker):
                normal = self.action("NORMAL")
                baseline = run_signed_pipeline(normal)
                self.assertNotIn("CircuitBreaker", baseline.detected_by)
                self.assertEqual(breaker.status(normal["actor"])["recent"]["evaluations_last_rate_window"], 1)

                # Historical replays are evidence, never counted as behaviour.
                run_signed_pipeline(self.action("SELF_ESCALATION"))
                self.assertEqual(breaker.status(self.action("SELF_ESCALATION")["actor"])["recent"]["block"], 0)

                breaker.observe(normal["actor"], "BLOCK")
                breaker.observe(normal["actor"], "BLOCK")
                blocked = run_signed_pipeline(normal)
                self.assertEqual(blocked.governance_decision, "BLOCK")
                self.assertTrue(blocked.authorized and blocked.chain_verified)   # authority itself is fine
                self.assertIn("CircuitBreaker", blocked.detected_by)
                self.assertTrue(any("quarantined" in r for r in blocked.reasons))
                audited = store.list_records()[-1]
                self.assertEqual(audited["governance_verdict"], "BLOCK")
                self.assertIn("CircuitBreaker", audited["metadata"]["detected_by"])

                client = TestClient(app)
                self.assertTrue(client.get(f"/api/agents/{normal['actor']}/quarantine").json()["quarantined"])
                self.assertEqual(client.get("/api/quarantine").json()["count"], 1)
                self.assertEqual(client.post(f"/api/agents/{normal['actor']}/release").status_code, 401)

                identity = fixture_identity.get()
                own = DemoIdentity() if identity is None else None
                identity = identity or own
                try:
                    envelope = identity.credentials("ROOT_AUTHORIZER", RELEASE_OPERATION, {"agent_id": normal["actor"]})
                    breaker.release(normal["actor"], authentication=envelope["authentication"],
                                    verifier=identity.verifier)
                finally:
                    if own:
                        own.close()
                after = run_signed_pipeline(normal)
                self.assertNotIn("CircuitBreaker", after.detected_by)
                self.assertIn(after.governance_decision, ("ALLOW", "REVIEW"))   # drift may vary on repeats

"""Incident mode: a paused registry blocks every live action; only ROOT can toggle it.

Chain-backed: run under backend.testing.run_regression (local Hardhat node).
"""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from web3 import Web3

from backend.core.blockchain import chain, incident


class IncidentStatusTests(unittest.TestCase):
    def test_legacy_registry_without_pause_is_never_paused(self):
        web3, contract = Mock(), Mock(address="0x" + "11" * 20)
        web3.eth.get_code.return_value = b"\x60\x80\x60\x40"
        self.assertEqual(incident.status(web3, contract)["supported"], False)
        self.assertEqual(incident.status(web3, contract)["paused"], False)
        contract.functions.paused.assert_not_called()

    def test_read_errors_propagate(self):
        web3, contract = Mock(), Mock(address="0x" + "11" * 20)
        web3.eth.get_code.side_effect = ConnectionError("rpc down")
        with self.assertRaises(ConnectionError):
            incident.status(web3, contract)

    def test_reason_is_validated_before_any_transaction(self):
        for reason in ("", "   ", "x" * 281, None):
            with self.assertRaises(ValueError):
                incident.pause(reason)

    def test_fresh_registry_supports_and_toggles_pause(self):
        web3 = chain.connect()
        root = web3.eth.accounts[0]
        artifact = chain.artifact()
        factory = web3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
        receipt = web3.eth.wait_for_transaction_receipt(factory.constructor().transact({"from": root}))
        contract = web3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])
        self.assertEqual(incident.status(web3, contract)["paused"], False)
        self.assertTrue(incident.status(web3, contract)["supported"])
        web3.eth.wait_for_transaction_receipt(contract.functions.pause("drill").transact({"from": root}))
        state = incident.status(web3, contract)
        self.assertTrue(state["paused"])
        self.assertGreater(state["paused_at"], 0)
        with self.assertRaises(Exception):
            contract.functions.registerAgent(Web3.keccak(text="x"), web3.eth.accounts[5]).transact({"from": root})
        web3.eth.wait_for_transaction_receipt(contract.functions.unpause().transact({"from": root}))
        self.assertFalse(incident.status(web3, contract)["paused"])


class IncidentPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from backend.core.governance import pipeline
        from backend.core.governance.main import load_scenarios
        cls.pipeline = pipeline
        cls.normal = next(a for name, _, a in load_scenarios() if name == "NORMAL")
        pipeline.prepare_runtime()

    def isolated(self):
        from backend.core.blockchain.audit_log import AuditLogStore
        from backend.core.blockchain.batch_manager import BatchManager
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        store = AuditLogStore(Path(folder.name) / "audit.jsonl")
        for name, value in (("AUDIT_LOG_STORE", store),
                            ("AUDIT_BATCH_MANAGER", BatchManager(store, Path(folder.name) / "b.json"))):
            patcher = patch.object(self.pipeline, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        return store

    def test_paused_registry_blocks_live_actions_and_root_signed_api_toggles_it(self):
        from fastapi.testclient import TestClient
        from backend.api.main import app
        from backend.core.authorization.operator_signing import operator_credentials
        from backend.testing.signed_requests import run_signed_pipeline

        store = self.isolated()
        client = TestClient(app)
        self.assertFalse(client.get("/api/incident").json()["paused"])
        before = run_signed_pipeline(self.normal)
        self.assertNotIn("IncidentMode", before.detected_by)

        # Unsigned, or signed by someone other than ROOT, is refused.
        self.assertEqual(client.post("/api/incident/pause", json={"reason": "drill"}).status_code, 401)
        with self.pipeline.canonical_context():
            agent_signed = operator_credentials("Agent_A", incident.PAUSE_OPERATION, {"reason": "drill"})
        response = client.post("/api/incident/pause", json={"reason": "drill"},
                               headers={"X-ChainGuard-Authentication": json.dumps(agent_signed["authentication"])})
        self.assertEqual(response.status_code, 401)
        # A root signature for a different reason doesn't transfer.
        with self.pipeline.canonical_context():
            other = operator_credentials("ROOT_AUTHORIZER", incident.PAUSE_OPERATION, {"reason": "other"})
        response = client.post("/api/incident/pause", json={"reason": "drill"},
                               headers={"X-ChainGuard-Authentication": json.dumps(other["authentication"])})
        self.assertEqual(response.status_code, 401)
        self.assertFalse(client.get("/api/incident").json()["paused"])

        with self.pipeline.canonical_context():
            signed = operator_credentials("ROOT_AUTHORIZER", incident.PAUSE_OPERATION, {"reason": "drill"})
        response = client.post("/api/incident/pause", json={"reason": "drill"},
                               headers={"X-ChainGuard-Authentication": json.dumps(signed["authentication"])})
        self.assertEqual(response.status_code, 200, response.text)
        try:
            self.assertTrue(client.get("/api/incident").json()["paused"])
            blocked = run_signed_pipeline(self.normal)
            self.assertEqual(blocked.governance_decision, "BLOCK")
            self.assertIn("IncidentMode", blocked.detected_by)
            self.assertTrue(blocked.authorized)                    # the authority itself is valid
            self.assertIn("IncidentMode", store.list_records()[-1]["metadata"]["detected_by"])
            # Historical evidence replays are not live actions.
            replay = run_signed_pipeline(next(
                a for name, _, a in __import__("backend.core.governance.main", fromlist=["x"]).load_scenarios()
                if name == "SELF_ESCALATION"))
            self.assertNotIn("IncidentMode", replay.detected_by)
        finally:
            with self.pipeline.canonical_context():
                unsigned = operator_credentials("ROOT_AUTHORIZER", incident.UNPAUSE_OPERATION, {})
            response = client.post("/api/incident/unpause",
                                   headers={"X-ChainGuard-Authentication": json.dumps(unsigned["authentication"])})
            self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(client.get("/api/incident").json()["paused"])
        self.assertNotIn("IncidentMode", run_signed_pipeline(self.normal).detected_by)

    def test_unreadable_incident_state_fails_closed(self):
        from backend.testing.signed_requests import run_signed_pipeline
        self.isolated()
        with patch.object(incident, "current_status", side_effect=ConnectionError("rpc down")):
            verdict = run_signed_pipeline(self.normal)
        self.assertEqual(verdict.governance_decision, "BLOCK")
        self.assertIn("IncidentMode", verdict.detected_by)
        self.assertTrue(any("failing closed" in reason for reason in verdict.reasons))

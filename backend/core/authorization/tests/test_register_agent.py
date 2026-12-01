"""Runtime agent admission: root-signed, persisted, permission-less, role-baselined."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from eth_account import Account

from backend.core.authorization import agents as a, state
from backend.core.authorization.authentication import AuthenticationError, RequestVerifier, sign_request
from backend.core.authorization.logger import ACTION_LOG


class RegisterAgentTests(unittest.TestCase):
    def setUp(self):
        self.saved = deepcopy((a.AGENTS, a.ROOT_AUTHORITY_RECORD, a.DELEGATION_LEDGER, ACTION_LOG))
        self.old_verifier = a._policy_verifier
        self.directory = tempfile.TemporaryDirectory(prefix="register-agent-")
        self.addCleanup(self.directory.cleanup)
        self.accounts = {}
        self.verifier = RequestVerifier("isolated-register-agent", self.address, Path(self.directory.name) / "nonces.json")
        a.AGENTS.clear(); a.ROOT_AUTHORITY_RECORD.clear(); a.DELEGATION_LEDGER.clear(); ACTION_LOG.clear()
        a._policy_verifier = None

    def tearDown(self):
        a.AGENTS.clear(); a.AGENTS.update(self.saved[0])
        a.ROOT_AUTHORITY_RECORD[:] = self.saved[1]; a.DELEGATION_LEDGER[:] = self.saved[2]
        ACTION_LOG[:] = self.saved[3]; a._policy_verifier = self.old_verifier

    def address(self, actor):
        return self.accounts.setdefault(actor, Account.create()).address

    def creds(self, actor, operation, payload):
        self.address(actor)
        return {"authentication": sign_request(self.accounts[actor], self.verifier.domain, actor, operation, payload),
                "verifier": self.verifier}

    def register(self, agent_id, role="worker", parent=None, baseline=None, signer="ROOT_AUTHORIZER"):
        payload = {"agent_id": agent_id, "role": role, "parent": parent, "baseline": baseline}
        return a.register_agent(agent_id, role, parent, baseline, **self.creds(signer, "register_agent", payload))

    def test_root_admits_an_agent_with_no_authority(self):
        self.assertEqual(self.register("Manager", "coordinator", baseline="coordinator")["result"], "ALLOWED")
        agent = a.AGENTS["Manager"]
        self.assertEqual((agent.role, agent.baseline, agent.status), ("coordinator", "coordinator", "ACTIVE"))
        self.assertEqual(agent.effective_permissions, [])
        self.assertEqual(ACTION_LOG[-1]["action"], "AGENT_REGISTERED")

    def test_registration_survives_a_policy_reload(self):
        self.register("Manager", baseline="coordinator")
        self.register("Manager.verifier-1", "verification", "Manager", "verification")
        a.AGENTS.clear()
        state.refresh_policy(self.verifier)
        self.assertEqual(sorted(a.AGENTS), ["Manager", "Manager.verifier-1"])
        self.assertEqual(a.AGENTS["Manager.verifier-1"].baseline, "verification")

    def test_only_root_can_admit(self):
        with self.assertRaises(AuthenticationError):
            a.register_agent("Evil", "worker", None, None)
        payload = {"agent_id": "Evil", "role": "worker", "parent": None, "baseline": None}
        forged = sign_request(Account.create(), self.verifier.domain, "ROOT_AUTHORIZER", "register_agent", payload)
        self.address("ROOT_AUTHORIZER")
        with self.assertRaisesRegex(AuthenticationError, "INVALID_IDENTITY_SIGNATURE"):
            a.register_agent("Evil", "worker", None, None, authentication=forged, verifier=self.verifier)
        self.assertNotIn("Evil", a.AGENTS)

    def test_signature_binds_role_parent_and_baseline(self):
        payload = {"agent_id": "W", "role": "verification", "parent": None, "baseline": "verification"}
        credentials = self.creds("ROOT_AUTHORIZER", "register_agent", payload)
        with self.assertRaisesRegex(AuthenticationError, "BINDING_MISMATCH"):
            a.register_agent("W", "verification", None, "payments", **credentials)
        self.assertNotIn("W", a.AGENTS)

    def test_invalid_duplicate_and_orphan_admissions_are_blocked(self):
        for bad in ("", "1abc", "has space", "x" * 97, "ROOT_AUTHORIZER", "a/b"):
            self.assertEqual(self.register(bad)["reason"], "INVALID_AGENT_IDENTITY", bad)
        self.assertEqual(self.register("W", role="")["reason"], "INVALID_AGENT_IDENTITY")
        self.register("W")
        self.assertEqual(self.register("W")["reason"], "AGENT_EXISTS")
        self.assertEqual(self.register("Child", parent="Ghost")["reason"], "PARENT_NOT_ACTIVE")

    def test_spawned_agent_only_gets_what_its_parent_delegates(self):
        self.register("Manager", baseline="coordinator")
        self.register("Manager.worker", parent="Manager", baseline="verification")
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).replace(microsecond=0).isoformat()
        payload = {"agent_id": "Manager", "permission": "VERIFY_ORDER", "expires_at": expiry}
        self.assertEqual(a.grant_root_permission("Manager", "VERIFY_ORDER", expires_at=expiry,
                                                 **self.creds("ROOT_AUTHORIZER", "root_grant", payload))["result"], "ALLOWED")
        parent_id = a.authority_paths("Manager", "VERIFY_ORDER")[0][-1]
        later = (datetime.now(timezone.utc) + timedelta(hours=2)).replace(microsecond=0).isoformat()
        payload = {"delegator": "Manager", "delegatee": "Manager.worker", "permission": "VERIFY_ORDER",
                   "expires_at": later, "parent_grant_id": parent_id}
        result = a.delegate_permission(a.AGENTS["Manager"], a.AGENTS["Manager.worker"], "VERIFY_ORDER",
                                       expires_at=later, parent_grant_id=parent_id,
                                       **self.creds("Manager", "delegate", payload))
        self.assertEqual(result["reason"], "CHILD_EXPIRY_EXCEEDS_PARENT")
        payload = {"delegator": "Manager", "delegatee": "Manager.worker", "permission": "PROCESS_PAYMENT",
                   "expires_at": expiry, "parent_grant_id": parent_id}
        result = a.delegate_permission(a.AGENTS["Manager"], a.AGENTS["Manager.worker"], "PROCESS_PAYMENT",
                                       expires_at=expiry, parent_grant_id=parent_id,
                                       **self.creds("Manager", "delegate", payload))
        self.assertEqual(result["result"], "BLOCKED")
        self.assertEqual(a.AGENTS["Manager.worker"].effective_permissions, [])

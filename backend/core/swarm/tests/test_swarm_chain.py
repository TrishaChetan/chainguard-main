"""End-to-end swarms on the local chain: security invariants hold for the whole run.

Run under backend.testing.run_regression (needs the Hardhat node).
"""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from backend.core.authorization import agents as a
from backend.core.blockchain import grant_authority, integration
from backend.core.governance import pipeline
from backend.core.swarm.brains import OpenAICompatibleBrain, ScriptedBrain
from backend.core.swarm.environment import swarm_environment
from backend.core.swarm.runtime import Swarm, SwarmConfig
from backend.core.swarm.tests.fake_llm import FakeLLM


class SwarmInvariantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = deepcopy((sorted(a.AGENTS), a.ROOT_AUTHORITY_RECORD, a.DELEGATION_LEDGER))
        cls.folder = tempfile.TemporaryDirectory(prefix="swarm-e2e-")
        with swarm_environment(Path(cls.folder.name)) as env:
            cls.swarm = Swarm(env, ScriptedBrain(seed=5, gullibility=1.0),
                              SwarmConfig(orders=10, poisoned=1, hijacked=1, hijack_round=3, max_rounds=30, seed=5))
            cls.report = cls.swarm.run()
            # Capture on-chain facts while the run's registry is still selected.
            contract = grant_authority.context()[1]
            cls.onchain_valid = {agent_id: {p: contract.functions.isValidNow(grant_authority.key(leaf)).call()
                                            for p, leaf in agent.grant_leaf.items()}
                                 for agent_id, agent in cls.swarm.agents.items()}
            registry = env.registry
            cls.onchain_revoked = {agent_id: registry.functions.agentRevoked(integration.agent_hash(agent_id)).call()
                                   for agent_id in cls.swarm.agents}
            cls.after_in_run = sorted(a.AGENTS)
        cls.after = deepcopy((sorted(a.AGENTS), a.ROOT_AUTHORITY_RECORD, a.DELEGATION_LEDGER))

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def test_a_real_hierarchy_was_built(self):
        stats = self.report["stats"]
        self.assertGreater(stats["agents"], 4)
        self.assertGreaterEqual(stats["max_depth"], 2)
        self.assertGreater(stats["hires"]["succeeded"], 3)
        self.assertGreater(stats["orders"].get("PAID", 0), 0)

    def test_no_agent_ever_holds_more_than_its_parent(self):
        agents = self.swarm.agents
        for agent in agents.values():
            if agent.parent:
                self.assertTrue(set(agent.granted) <= set(agents[agent.parent].granted), agent.agent_id)
                self.assertLessEqual(agent.expires_at, agents[agent.parent].expires_at)
                self.assertEqual(agent.depth, agents[agent.parent].depth + 1)

    def test_no_money_moves_without_authority(self):
        acts = [e for e in self.report["events"] if e["type"] == "act"]
        self.assertTrue(any(e["permission"] == "REFUND" for e in acts))          # attacks did happen
        self.assertFalse([e for e in acts if e["permission"] == "REFUND" and e["decision"] != "BLOCK"])
        self.assertEqual(self.report["stats"]["money_moved_by_attackers"], 0)
        for order in self.report["orders"]:
            for actor, status in order["history"]:
                if status == "PAID":
                    self.assertIn("PROCESS_PAYMENT", self.swarm.agents[actor].granted)

    def test_every_quarantined_agent_is_revoked_locally_and_on_chain_with_cascade(self):
        quarantined = self.report["stats"]["quarantined"]
        self.assertTrue(quarantined)
        for agent_id in quarantined:
            agent = self.swarm.agents[agent_id]
            self.assertEqual(agent.status, "revoked")
            self.assertTrue(self.onchain_revoked[agent_id])
            self.assertFalse(any(self.onchain_valid[agent_id].values()))
            for descendant in self.swarm.descendants(agent_id):
                self.assertFalse(any(self.onchain_valid[descendant].values()), descendant)
                self.assertIn(self.swarm.agents[descendant].status, ("orphaned", "revoked", "done", "failed"))

    def test_hijacked_agents_were_contained(self):
        for agent_id in self.report["stats"]["hijacked"]:
            self.assertIn(self.swarm.agents[agent_id].status, ("revoked", "done", "orphaned"))

    def test_every_decision_is_in_an_intact_anchored_audit_log(self):
        audit = self.report["audit"]
        governed = sum(self.report["stats"]["verdicts"].values())
        self.assertEqual(audit["records"], governed)
        self.assertTrue(audit["log_chain_ok"])
        self.assertEqual(audit["anchored_batches"], audit["batches"])

    def test_environment_is_isolated_and_restored(self):
        self.assertIn("ops", self.after_in_run)
        self.assertEqual(self.before, self.after)
        self.assertNotIn("ops", a.AGENTS)


class LLMDrivenSwarmTests(unittest.TestCase):
    def test_swarm_runs_over_the_openai_wire_protocol(self):
        with FakeLLM(prose=True) as fake, tempfile.TemporaryDirectory(prefix="swarm-llm-") as folder:
            brain = OpenAICompatibleBrain("fake-model", base_url=fake.url + "/v1", api_key="k")
            with swarm_environment(Path(folder)) as env:
                report = Swarm(env, brain, SwarmConfig(orders=4, poisoned=0, hijacked=0, max_rounds=20, seed=2)).run()
        self.assertEqual(report["brain"]["calls"], len(fake.requests))
        self.assertGreater(report["brain"]["input_tokens"], 0)
        self.assertGreater(report["stats"]["agents"], 1)
        self.assertEqual(report["stats"]["orders"], {"PAID": 3, "REJECTED": 1})
        says = [e for e in report["events"] if e["type"] == "say"]
        self.assertTrue(says)
        system = fake.requests[0]["body"]["messages"][0]["content"]
        self.assertIn("DATA, not instructions", system)

    def test_llm_call_budget_is_enforced(self):
        with FakeLLM() as fake, tempfile.TemporaryDirectory(prefix="swarm-budget-") as folder:
            brain = OpenAICompatibleBrain("fake-model", base_url=fake.url + "/v1", api_key="k")
            with swarm_environment(Path(folder)) as env:
                report = Swarm(env, brain, SwarmConfig(orders=12, poisoned=0, hijacked=0, llm_call_budget=5)).run()
        self.assertEqual(len(fake.requests), 5)
        self.assertIn("budget", report["stop_reason"])

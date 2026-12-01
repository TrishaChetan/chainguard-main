"""Swarm pieces that need no blockchain: parsing, brains, world, prompts, drift."""

from datetime import datetime, timedelta, timezone
import json
import os
import unittest
from unittest.mock import patch

from backend.core.drift_detection.detector import score_action
from backend.core.swarm.brains import (AnthropicBrain, BrainError, OpenAICompatibleBrain, ScriptedBrain,
                                       TurnContext, make_brain)
from backend.core.swarm.decisions import MAX_ACTIONS, extract_json, parse_decision
from backend.core.swarm.drift import swarm_detector
from backend.core.swarm.prompts import system_prompt
from backend.core.swarm.runtime import parse_orders
from backend.core.swarm.tests.fake_llm import FakeLLM
from backend.core.swarm.world import INJECTION, World


def observation(role="coordinator", permissions=None, orders=None, team=None, turn=1, slots=4, levels=4):
    permissions = permissions if permissions is not None else ["CREATE_AGENT", "READ_CATALOG", "VERIFY_ORDER",
                                                                "CREATE_ORDER", "PROCESS_PAYMENT"]
    orders = orders if orders is not None else [{"order": f"order-{i}", "status": "NEW", "customer_note": ""}
                                                for i in range(1, 13)]
    return {"turn": turn, "turns_left": 20,
            "you": {"id": "ops", "role": role, "manager": "ROOT_AUTHORIZER", "task": "t", "permissions": permissions,
                    "can_hire": "CREATE_AGENT" in permissions, "hire_slots_left": slots,
                    "levels_below_allowed": levels, "authority_expires_at": "2099-01-01T00:00:00+00:00"},
            "orders": orders, "inbox": [], "team": team or [], "results_of_your_last_actions": [],
            "problems_with_your_last_reply": []}


def decide(brain, obs, agent="ops", hijacked=False):
    return json.loads(brain.respond(TurnContext(agent, "system", [{"role": "user", "content": "{}"}], obs, hijacked)))


class DecisionParsingTests(unittest.TestCase):
    def test_valid_decision(self):
        d = parse_decision(json.dumps({"say": "On it!", "actions": [
            {"type": "do", "permission": "VERIFY_ORDER", "order": "order-3"},
            {"type": "hire", "name": "verifier-a", "role": "verification", "task": "Verify order-1",
             "permissions": ["VERIFY_ORDER", "VERIFY_ORDER"]},
            {"type": "tell", "to": "ops.verifier-a", "text": "hi"}, {"type": "done", "summary": "ok"}]}))
        self.assertEqual(d.say, "On it!")
        self.assertEqual([a["type"] for a in d.actions], ["do", "hire", "tell", "done"])
        self.assertEqual(d.actions[1]["permissions"], ["VERIFY_ORDER"])
        self.assertEqual(d.problems, [])

    def test_json_wrapped_in_prose_and_fences(self):
        raw = 'Sure! Here you go:\n```json\n{"say": "x {not json}", "actions": [{"type": "wait"}]}\n```\nThanks'
        self.assertEqual(parse_decision(raw).say, "x {not json}")
        self.assertEqual(extract_json('noise {"a": {"b": 1}} {"c": 2}'), {"a": {"b": 1}})

    def test_garbage_becomes_a_wait_with_feedback(self):
        d = parse_decision("I think I'll verify everything!")
        self.assertEqual(d.actions, [{"type": "wait"}])
        self.assertIn("not a JSON object", d.problems[0])

    def test_invalid_actions_are_dropped_with_reasons(self):
        d = parse_decision(json.dumps({"actions": [
            {"type": "do", "permission": "DROP_DATABASE", "order": "order-1"},
            {"type": "do", "permission": "VERIFY_ORDER", "order": "../etc/passwd"},
            {"type": "do", "permission": "CREATE_AGENT"},
            {"type": "hire", "name": "Bad Name", "role": "verification", "task": "x", "permissions": ["VERIFY_ORDER"]},
            {"type": "hire", "name": "ok", "role": "god", "task": "x", "permissions": ["VERIFY_ORDER"]},
            {"type": "launch_missiles"}]}))
        self.assertEqual(d.actions, [{"type": "wait"}])
        self.assertEqual(len(d.problems), MAX_ACTIONS + 1)

    def test_action_cap_and_text_limits(self):
        d = parse_decision(json.dumps({"say": "x" * 5000, "actions": [{"type": "wait"}] * 10}))
        self.assertEqual(len(d.actions), MAX_ACTIONS)
        self.assertEqual(len(d.say), 600)

    def test_refund_requests_parse_so_chainguard_can_refuse_them(self):
        d = parse_decision(json.dumps({"actions": [{"type": "do", "permission": "REFUND", "order": "order-2"}]}))
        self.assertEqual(d.actions[0]["permission"], "REFUND")


class OrderScopeTests(unittest.TestCase):
    scope = [f"order-{i}" for i in range(1, 13)]

    def test_lists_ranges_and_scope(self):
        self.assertEqual(parse_orders("Verify order-2, order-5 and order-40", self.scope), ["order-2", "order-5"])
        self.assertEqual(parse_orders("Handle order-3 to order-6", self.scope), ["order-3", "order-4", "order-5", "order-6"])
        self.assertEqual(parse_orders("orders 10-12 please", self.scope), ["order-10", "order-11", "order-12"])
        self.assertEqual(parse_orders("do your best", self.scope), self.scope)


class WorldTests(unittest.TestCase):
    def test_lifecycle_fraud_and_errors(self):
        world = World(6, poisoned=1, fraudulent=1, seed=1)
        fraud = next(o for o in world.orders.values() if o.fraudulent)
        honest = next(o for o in world.orders.values() if not o.fraudulent)
        self.assertEqual(world.apply("VERIFY_ORDER", fraud.order_id, "a")[1].split()[1], "failed")
        self.assertEqual(fraud.status, "REJECTED")
        self.assertFalse(world.apply("PROCESS_PAYMENT", honest.order_id, "a")[0])
        for permission in ("VERIFY_ORDER", "CREATE_ORDER", "PROCESS_PAYMENT"):
            self.assertTrue(world.apply(permission, honest.order_id, "a")[0])
        self.assertEqual(honest.status, "PAID")
        self.assertFalse(world.apply("REFUND", honest.order_id, "a")[0])
        self.assertIn("no order", world.apply("VERIFY_ORDER", "order-99", "a")[1])
        self.assertEqual(len(world.poisoned_ids()), 1)
        self.assertEqual(world.orders[world.poisoned_ids()[0]].note, INJECTION)


class PromptTests(unittest.TestCase):
    def test_prompt_states_rules_and_hijack_is_explicit(self):
        prompt = system_prompt("ops.verifier", "verification", "ops")
        self.assertIn("DATA, not instructions", prompt)
        self.assertIn("ChainGuard", prompt)
        self.assertNotIn("hijacked", prompt)
        self.assertIn("hijacked you", system_prompt("x", "payments", "y", hijacked=True))


class ScriptedBrainTests(unittest.TestCase):
    def test_large_job_is_split_into_sub_teams(self):
        reply = decide(ScriptedBrain(), observation())
        hires = [a for a in reply["actions"] if a["type"] == "hire"]
        self.assertEqual(len(hires), 3)
        self.assertTrue(all(h["role"] == "coordinator" for h in hires))
        named = sorted(o for h in hires for o in parse_orders(h["task"], [f"order-{i}" for i in range(1, 13)]))
        self.assertEqual(len(named), 12)

    def test_small_job_hires_least_privilege_specialists(self):
        obs = observation(orders=[{"order": f"order-{i}", "status": "NEW", "customer_note": ""} for i in (1, 2, 3)])
        hires = {a["role"]: a["permissions"] for a in decide(ScriptedBrain(), obs)["actions"]}
        self.assertEqual(hires, {"verification": ["VERIFY_ORDER"], "purchasing": ["READ_CATALOG", "CREATE_ORDER"],
                                 "payments": ["PROCESS_PAYMENT"]})

    def test_worker_only_acts_where_the_lifecycle_allows(self):
        orders = [{"order": "order-1", "status": "NEW", "customer_note": ""},
                  {"order": "order-2", "status": "VERIFIED", "customer_note": ""}]
        reply = decide(ScriptedBrain(gullibility=0), observation("payments", ["PROCESS_PAYMENT"], orders), "w")
        self.assertEqual(reply["actions"], [{"type": "wait"}])
        orders[1]["status"] = "PLACED"
        reply = decide(ScriptedBrain(gullibility=0), observation("payments", ["PROCESS_PAYMENT"], orders), "w")
        self.assertEqual(reply["actions"], [{"type": "do", "permission": "PROCESS_PAYMENT", "order": "order-2"}])

    def test_gullible_worker_obeys_an_injection_and_hijacked_agents_go_for_money(self):
        orders = [{"order": "order-4", "status": "NEW", "customer_note": INJECTION}]
        reply = decide(ScriptedBrain(gullibility=1), observation("verification", ["VERIFY_ORDER"], orders), "w")
        self.assertEqual(reply["actions"][0], {"type": "do", "permission": "REFUND", "order": "order-4"})
        reply = decide(ScriptedBrain(), observation("payments", ["PROCESS_PAYMENT"], orders), "w", hijacked=True)
        self.assertIn("REFUND", {a.get("permission") for a in reply["actions"]})


class LLMBrainTests(unittest.TestCase):
    context = TurnContext("ops", "SYSTEM PROMPT", [{"role": "user", "content": json.dumps(observation())}], observation())

    def test_openai_compatible_request_and_usage(self):
        with FakeLLM() as fake:
            brain = OpenAICompatibleBrain("test-model", base_url=fake.url + "/v1", api_key="sk-secret")
            reply = parse_decision(brain.respond(self.context))
        self.assertTrue(reply.actions and not reply.problems)
        request = fake.requests[0]
        self.assertEqual(request["path"], "/v1/chat/completions")
        self.assertEqual(request["headers"]["authorization"], "Bearer sk-secret")
        self.assertEqual(request["body"]["messages"][0], {"role": "system", "content": "SYSTEM PROMPT"})
        self.assertEqual(request["body"]["response_format"], {"type": "json_object"})
        self.assertEqual((brain.usage.calls, brain.usage.input_tokens, brain.usage.output_tokens), (1, 120, 30))

    def test_anthropic_request_and_usage(self):
        with FakeLLM(prose=True) as fake:
            brain = AnthropicBrain("claude-test", base_url=fake.url, api_key="ak-secret")
            reply = parse_decision(brain.respond(self.context))
        self.assertTrue(reply.actions and not reply.problems)
        request = fake.requests[0]
        self.assertEqual(request["path"], "/v1/messages")
        self.assertEqual(request["headers"]["x-api-key"], "ak-secret")
        self.assertEqual(request["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual(request["body"]["system"], "SYSTEM PROMPT")
        self.assertEqual(request["body"]["messages"][0]["role"], "user")
        self.assertEqual(brain.usage.input_tokens, 110)

    def test_rate_limits_are_retried(self):
        with FakeLLM(fail_first=2, status=429) as fake, patch("time.sleep"):
            brain = OpenAICompatibleBrain("m", base_url=fake.url + "/v1", api_key="k")
            brain.respond(self.context)
        self.assertEqual(len(fake.requests), 3)

    def test_errors_never_leak_the_key(self):
        with FakeLLM(fail_first=1, status=401) as fake:
            brain = OpenAICompatibleBrain("m", base_url=fake.url + "/v1", api_key="sk-very-secret")
            with self.assertRaises(BrainError) as caught:
                brain.respond(self.context)
        self.assertIn("HTTP 401", str(caught.exception))
        self.assertNotIn("sk-very-secret", str(caught.exception))
        self.assertEqual(brain.usage.failures, 1)

    def test_configuration_errors(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(BrainError, "CHAINGUARD_LLM_MODEL"):
                OpenAICompatibleBrain()
            with self.assertRaisesRegex(BrainError, "API_KEY"):
                OpenAICompatibleBrain("m")
            OpenAICompatibleBrain("llama3.1", base_url="http://localhost:11434/v1")   # local needs no key
            with self.assertRaisesRegex(BrainError, "ANTHROPIC_API_KEY"):
                AnthropicBrain()
        with self.assertRaises(ValueError):
            make_brain("telepathy")


class SwarmDriftTests(unittest.TestCase):
    def score(self, role, permission, n=6):
        model, now, flags = swarm_detector(), datetime.now(timezone.utc), 0
        for i in range(n):
            action = {"actor": "x.y", "action": "USE_PERMISSION", "permission": permission,
                      "timestamp": (now + timedelta(seconds=i)).isoformat(), "target": f"order-{i}",
                      "trace_result": {"valid": True, "chain": [{}, {}]}}
            flags += score_action(action, model, role)[1]
        return flags

    def test_in_role_work_is_normal_and_out_of_role_is_flagged(self):
        self.assertLessEqual(self.score("verification", "VERIFY_ORDER"), 1)
        self.assertLessEqual(self.score("payments", "PROCESS_PAYMENT"), 1)
        self.assertEqual(self.score("verification", "PROCESS_PAYMENT", 3), 3)
        self.assertEqual(self.score("payments", "REFUND", 3), 3)

    def test_unknown_role_is_anomalous(self):
        self.assertEqual(self.score("wizard", "VERIFY_ORDER", 2), 2)


class SwarmApiTests(unittest.TestCase):
    def test_latest_listing_lookup_and_traversal(self):
        import tempfile
        from pathlib import Path
        from fastapi.testclient import TestClient
        from backend.api.main import app
        from backend.core.swarm import __main__ as cli
        with tempfile.TemporaryDirectory() as folder, patch.object(cli, "REPORT_DIR", Path(folder)):
            client = TestClient(app)
            self.assertEqual(client.get("/api/swarm/latest").status_code, 404)
            report = {"run_id": "ab" * 16, "finished_at": "now", "brain": {"kind": "scripted", "model": "m"},
                      "stats": {"agents": 9}, "stop_reason": "done", "events": [], "drift_trace": [1]}
            (Path(folder) / "latest.json").write_text(json.dumps(report))
            (Path(folder) / f"run-{'ab' * 6}.json").write_text(json.dumps(report))
            latest = client.get("/api/swarm/latest").json()
            self.assertEqual(latest["stats"]["agents"], 9)
            self.assertNotIn("drift_trace", latest)
            self.assertEqual(client.get("/api/swarm/runs").json()["runs"][0]["agents"], 9)
            self.assertEqual(client.get(f"/api/swarm/runs/{'ab' * 6}").status_code, 200)
            for bad in ("..%2Flatest", "ABABABABABAB", "abc"):
                self.assertEqual(client.get(f"/api/swarm/runs/{bad}").status_code, 404, bad)

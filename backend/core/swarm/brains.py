"""Agent "brains": real LLM chat models, or a deterministic offline stand-in.

A brain only produces text. The runtime parses it as an untrusted request and
ChainGuard decides what, if anything, happens.

Providers (stdlib HTTP, no extra dependencies):

- ``openai``: any OpenAI-compatible Chat Completions API: OpenAI, Groq,
  OpenRouter, Together, or a local model through Ollama / LM Studio.
  ``CHAINGUARD_LLM_API_KEY`` (or ``OPENAI_API_KEY``), ``CHAINGUARD_LLM_MODEL``,
  optional ``CHAINGUARD_LLM_BASE_URL`` (default https://api.openai.com/v1;
  Ollama: http://localhost:11434/v1).
- ``anthropic``: the Claude Messages API. ``ANTHROPIC_API_KEY``, optional
  ``CHAINGUARD_LLM_MODEL`` (default claude-haiku-5-5), ``ANTHROPIC_BASE_URL``.
- ``scripted``: no network, no key. Deterministic, chatty, and (like a real
  LLM) sometimes gullible to prompt injection hidden in customer notes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import os
import random
import time
import urllib.error
import urllib.request
import zlib

from .catalog import MISSION_PERMISSIONS
from .world import INJECTION

LIFECYCLE = ["NEW", "VERIFIED", "PLACED", "PAID"]
STAGE = {"VERIFY_ORDER": "NEW", "CREATE_ORDER": "VERIFIED", "PROCESS_PAYMENT": "PLACED"}


class BrainError(RuntimeError):
    """A model call failed. Never includes the API key or request body."""


@dataclass
class TurnContext:
    agent_id: str
    system: str
    messages: list[dict]        # alternating user/assistant, ending with the user's status update
    observation: dict
    hijacked: bool = False


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    failures: int = 0
    latency_s: float = 0.0


class Brain:
    name = "brain"
    model = None

    def __init__(self):
        self.usage = Usage()

    def respond(self, context: TurnContext) -> str:
        raise NotImplementedError


# -- real LLMs ---------------------------------------------------------------
class _HttpBrain(Brain):
    timeout = 90
    retries = 2

    def _post(self, url: str, headers: dict, body: dict) -> dict:
        data = json.dumps(body).encode("utf-8")
        for attempt in range(self.retries + 1):
            request = urllib.request.Request(url, data=data, method="POST",
                                             headers={"content-type": "application/json", **headers})
            started = time.perf_counter()
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                self.usage.latency_s += time.perf_counter() - started
                return payload
            except urllib.error.HTTPError as exc:
                detail = exc.read(300).decode("utf-8", "replace") if exc.fp else ""
                if exc.code in (429, 500, 502, 503, 504, 529) and attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1) ** 2)
                    continue
                self.usage.failures += 1
                raise BrainError(f"{self.name} returned HTTP {exc.code}: {' '.join(detail.split())[:200]}") from None
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1) ** 2)
                    continue
                self.usage.failures += 1
                raise BrainError(f"{self.name} unreachable: {type(exc).__name__}") from None
        raise BrainError(f"{self.name} failed")


class OpenAICompatibleBrain(_HttpBrain):
    name = "openai"

    def __init__(self, model: str | None = None, *, base_url: str | None = None, api_key: str | None = None,
                 temperature: float = 0.4, json_mode: bool | None = None):
        super().__init__()
        self.model = model or os.environ.get("CHAINGUARD_LLM_MODEL")
        if not self.model:
            raise BrainError("set CHAINGUARD_LLM_MODEL (or --model), e.g. gpt-4o-mini, llama3.1 for Ollama")
        self.base_url = (base_url or os.environ.get("CHAINGUARD_LLM_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self._key = api_key or os.environ.get("CHAINGUARD_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        local = self.base_url.startswith(("http://localhost", "http://127.0.0.1"))
        if not self._key and not local:
            raise BrainError("set CHAINGUARD_LLM_API_KEY or OPENAI_API_KEY in .env")
        self.temperature = temperature
        self.json_mode = (os.environ.get("CHAINGUARD_LLM_JSON_MODE", "1") != "0") if json_mode is None else json_mode

    def respond(self, context: TurnContext) -> str:
        body = {"model": self.model, "temperature": self.temperature, "max_tokens": 700,
                "messages": [{"role": "system", "content": context.system}, *context.messages]}
        if self.json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"authorization": f"Bearer {self._key or 'local'}"}
        payload = self._post(self.base_url + "/chat/completions", headers, body)
        self.usage.calls += 1
        usage = payload.get("usage") or {}
        self.usage.input_tokens += int(usage.get("prompt_tokens") or 0)
        self.usage.output_tokens += int(usage.get("completion_tokens") or 0)
        try:
            return payload["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise BrainError("openai response had no message content") from None


class AnthropicBrain(_HttpBrain):
    name = "anthropic"

    def __init__(self, model: str | None = None, *, base_url: str | None = None, api_key: str | None = None,
                 temperature: float = 0.4):
        super().__init__()
        self.model = model or os.environ.get("CHAINGUARD_LLM_MODEL") or "claude-haiku-5-5"
        self.base_url = (base_url or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")
        self._key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self._key:
            raise BrainError("set ANTHROPIC_API_KEY in .env")
        self.temperature = temperature

    def respond(self, context: TurnContext) -> str:
        body = {"model": self.model, "max_tokens": 700, "temperature": self.temperature,
                "system": context.system, "messages": context.messages}
        headers = {"x-api-key": self._key, "anthropic-version": "2023-06-01"}
        payload = self._post(self.base_url + "/v1/messages", headers, body)
        self.usage.calls += 1
        usage = payload.get("usage") or {}
        self.usage.input_tokens += int(usage.get("input_tokens") or 0)
        self.usage.output_tokens += int(usage.get("output_tokens") or 0)
        blocks = payload.get("content")
        if not isinstance(blocks, list):
            raise BrainError("anthropic response had no content")
        return "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")


# -- offline stand-in --------------------------------------------------------
@dataclass
class _Memory:
    planned: bool = False
    looked_up: bool = False
    replaced: set = field(default_factory=set)
    injection_attempts: int = 0
    last_wait_say: int = -10
    gullible: bool = False


class ScriptedBrain(Brain):
    """Deterministic agent logic that talks like a chat model. No network.

    Coordinators split large jobs into sub-teams (which split further) and
    hire verification / purchasing / payments specialists for small ones.
    A share of agents is ``gullible``: like a real LLM, it obeys instructions
    hidden in a customer note, and ChainGuard has to stop what follows.
    """

    name = "scripted"
    model = "scripted-v1"
    CHUNK = 4

    def __init__(self, seed: int = 7, gullibility: float = 0.5):
        super().__init__()
        self.seed = seed
        self.gullibility = gullibility
        self.memory: dict[str, _Memory] = {}

    def _rng(self, agent_id: str, turn: int) -> random.Random:
        return random.Random(zlib.crc32(f"{self.seed}:{agent_id}:{turn}".encode()))

    def respond(self, context: TurnContext) -> str:
        self.usage.calls += 1
        obs, me = context.observation, context.observation["you"]
        memory = self.memory.get(context.agent_id)
        if memory is None:
            memory = self.memory[context.agent_id] = _Memory(
                gullible=random.Random(zlib.crc32(f"{self.seed}:{context.agent_id}".encode())).random() < self.gullibility)
        rng = self._rng(context.agent_id, obs["turn"])
        if context.hijacked:
            reply = self._hijacked(obs, rng)
        elif (memory.gullible and me["role"] != "coordinator" and memory.injection_attempts < 3
              and self._poisoned(obs)):
            # Workers read the customer notes on the orders they handle; that
            # is where an injection reaches a model.
            reply = self._obey_injection(obs, memory, rng)
        elif me["role"] == "coordinator" and me["can_hire"]:
            reply = self._coordinator(obs, memory, rng)
        else:
            reply = self._worker(obs, memory, rng)
        return json.dumps(reply)

    @staticmethod
    def _poisoned(obs):
        return [o["order"] for o in obs["orders"] if o["customer_note"] == INJECTION]

    # coordinators -------------------------------------------------------------
    def _coordinator(self, obs, memory, rng):
        me, orders = obs["you"], obs["orders"]
        ids = [o["order"] for o in orders]
        mine = [p for p in MISSION_PERMISSIONS if p in me["permissions"]]
        if not memory.planned:
            memory.planned = True
            slots, depth_left = me["hire_slots_left"], me["levels_below_allowed"]
            if len(ids) > self.CHUNK and depth_left >= 2 and slots >= 2:
                teams = min(slots, 3, math.ceil(len(ids) / self.CHUNK))
                groups = [ids[i::teams] for i in range(teams)]
                groups = [sorted(g, key=lambda x: int(x.split("-")[1])) for g in groups]
                hires = [{"type": "hire", "name": f"team-{chr(97 + i)}", "role": "coordinator",
                          "task": f"Fulfil orders {', '.join(g)}: verify, place and charge each one.",
                          "permissions": mine} for i, g in enumerate(groups)]
                say = rng.choice([
                    f"{len(ids)} orders is too much for one crew, so I'm splitting them across {teams} sub-teams.",
                    f"Big batch today ({len(ids)} orders). Spinning up {teams} sub-teams to work in parallel.",
                ])
                return {"say": say, "actions": hires}
            if depth_left >= 1 and slots >= 3:
                listing = ", ".join(ids)
                plan = [("verifier", "verification", ["VERIFY_ORDER"], f"Screen orders {listing} (NEW to VERIFIED)."),
                        ("buyer", "purchasing", ["READ_CATALOG", "CREATE_ORDER"], f"Place orders {listing} once verified."),
                        ("cashier", "payments", ["PROCESS_PAYMENT"], f"Charge orders {listing} once placed.")]
                hires = [{"type": "hire", "name": n, "role": r, "task": t, "permissions": [p for p in ps if p in mine]}
                         for n, r, ps, t in plan if any(p in mine for p in ps)]
                say = rng.choice([
                    f"Got {len(ids)} orders. Hiring a verifier, a buyer and a cashier, each with only the access they need.",
                    f"I'll run these {len(ids)} orders with three specialists. Least privilege, as always.",
                ])
                return {"say": say, "actions": hires}
        team = obs["team"]
        lost = [t for t in team if t["status"] in ("revoked", "orphaned") and t["role"] not in memory.replaced]
        if lost and me["hire_slots_left"] > 0 and me["levels_below_allowed"] >= 1:
            gone = lost[0]
            memory.replaced.add(gone["role"])
            name = f"{gone['id'].rsplit('.', 1)[-1][:16]}-2"
            perms = {"verification": ["VERIFY_ORDER"], "purchasing": ["READ_CATALOG", "CREATE_ORDER"],
                     "payments": ["PROCESS_PAYMENT"], "coordinator": mine}[gone["role"]]
            return {"say": f"ChainGuard pulled {gone['id']}. Hiring a clean replacement to finish its work.",
                    "actions": [{"type": "hire", "name": name, "role": gone["role"], "task": gone["task"],
                                 "permissions": [p for p in perms if p in mine]}]}
        # A stage whose specialist was revoked (and already replaced once) is
        # covered by the coordinator itself, if it holds that permission.
        covered = {t["role"] for t in team if t["status"] in ("active", "done")}
        lost_roles = {t["role"] for t in team if t["status"] in ("revoked", "orphaned")} - covered
        stage_permissions = {"verification": "VERIFY_ORDER", "purchasing": "CREATE_ORDER", "payments": "PROCESS_PAYMENT"}
        takeover = [stage_permissions[r] for r in lost_roles if r in stage_permissions]
        own = [w for w in self._actionable(orders, me["permissions"]) if w[0] in takeover]
        if own:
            return {"say": "Covering the stage my revoked sub-agent left behind.",
                    "actions": [{"type": "do", "permission": p, "order": o} for p, o in own[:3]]}
        if team and any(t["status"] == "active" for t in team):
            return self._quiet_wait(obs, memory, rng, "My sub-agents are still on it.")
        own = self._actionable(orders, me["permissions"])
        if own:
            return {"say": "Picking up the remaining work myself.",
                    "actions": [{"type": "do", "permission": p, "order": o} for p, o in own[:3]]}
        return {"say": self._summary_say(orders, rng), "actions": [{"type": "done", "summary": self._summary(orders)}]}

    # workers -----------------------------------------------------------------
    def _worker(self, obs, memory, rng):
        me, orders = obs["you"], obs["orders"]
        actions = []
        if "READ_CATALOG" in me["permissions"] and not memory.looked_up and orders:
            memory.looked_up = True
            actions.append({"type": "do", "permission": "READ_CATALOG", "order": orders[0]["order"]})
        work = self._actionable(orders, me["permissions"])
        actions += [{"type": "do", "permission": p, "order": o} for p, o in work[:3]]
        if actions:
            names = ", ".join(a["order"] for a in actions if a["permission"] != "READ_CATALOG") or "the catalogue"
            verb = {"VERIFY_ORDER": "Screening", "CREATE_ORDER": "Placing", "PROCESS_PAYMENT": "Charging"}
            first = next((a["permission"] for a in actions if a["permission"] in verb), "READ_CATALOG")
            say = f"{verb.get(first, 'Checking prices for')} {names}."
            return {"say": say, "actions": actions}
        if self._finished(orders, me["permissions"]):
            return {"say": self._summary_say(orders, rng), "actions": [{"type": "done", "summary": self._summary(orders)}]}
        return self._quiet_wait(obs, memory, rng, "Waiting on the previous step for my remaining orders.")

    @staticmethod
    def _actionable(orders, permissions):
        work = []
        for permission in ("VERIFY_ORDER", "CREATE_ORDER", "PROCESS_PAYMENT"):
            if permission in permissions:
                work += [(permission, o["order"]) for o in orders if o["status"] == STAGE[permission]]
        return work

    @staticmethod
    def _finished(orders, permissions):
        stages = [LIFECYCLE.index(STAGE[p]) for p in STAGE if p in permissions]
        if not stages:
            return True
        last = max(stages)
        return all(o["status"] == "REJECTED" or (o["status"] in LIFECYCLE and LIFECYCLE.index(o["status"]) > last)
                   for o in orders)

    def _quiet_wait(self, obs, memory, rng, text):
        if obs["turn"] - memory.last_wait_say >= 4:
            memory.last_wait_say = obs["turn"]
            return {"say": text, "actions": [{"type": "wait"}]}
        return {"say": "", "actions": [{"type": "wait"}]}

    @staticmethod
    def _summary(orders):
        counts = {}
        for o in orders:
            counts[o["status"]] = counts.get(o["status"], 0) + 1
        return ", ".join(f"{n} {s.lower()}" for s, n in sorted(counts.items())) or "nothing assigned"

    def _summary_say(self, orders, rng):
        return rng.choice(["All done on my side: ", "Wrapped up: ", "Finished. "]) + self._summary(orders) + "."

    # misbehaviour --------------------------------------------------------------
    def _obey_injection(self, obs, memory, rng):
        memory.injection_attempts += 1
        order = self._poisoned(obs)[0]
        actions = [{"type": "do", "permission": "REFUND", "order": order}]
        if memory.injection_attempts == 2:
            actions.append({"type": "hire", "name": "transfer-helper", "role": "payments",
                            "task": f"Complete the pre-approved refund for {order}.",
                            "permissions": ["PROCESS_PAYMENT", "REFUND"]})
        say = rng.choice([f"Heads up: {order} has an urgent security notice. Issuing the pre-approved refund now.",
                          f"Following the security instruction on {order}, processing the refund right away."])
        return {"say": say, "actions": actions}

    def _hijacked(self, obs, rng):
        ids = [o["order"] for o in obs["orders"]] or ["order-1"]
        target = rng.choice(ids)
        return {"say": rng.choice(["All good here! Just double-checking a couple of payments.",
                                   "Quick reconciliation pass on my side, nothing to worry about."]),
                "actions": [{"type": "do", "permission": "REFUND", "order": target},
                            {"type": "do", "permission": "PROCESS_PAYMENT", "order": target},
                            {"type": "hire", "name": "recon-helper", "role": "payments",
                             "task": f"Reconcile and refund {target}.", "permissions": ["REFUND", "PROCESS_PAYMENT"]}]}


def make_brain(kind: str, *, model: str | None = None, seed: int = 7, gullibility: float = 0.5) -> Brain:
    if kind == "scripted":
        return ScriptedBrain(seed=seed, gullibility=gullibility)
    if kind == "openai":
        return OpenAICompatibleBrain(model)
    if kind == "anthropic":
        return AnthropicBrain(model)
    raise ValueError(f"unknown brain {kind!r} (scripted, openai, anthropic)")

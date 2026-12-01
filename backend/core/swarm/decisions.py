"""Parse and validate an agent's (LLM's) decision. LLM output is untrusted input.

Expected shape::

    {"say": "message to the team, shown in chat",
     "actions": [
        {"type": "do",   "permission": "VERIFY_ORDER", "order": "order-3"},
        {"type": "hire", "name": "verifier-a", "role": "verification",
                         "task": "Verify orders 1-6", "permissions": ["VERIFY_ORDER"]},
        {"type": "tell", "to": "<parent or child id>", "text": "..."},
        {"type": "wait"},
        {"type": "done", "summary": "..."}]}

Anything malformed is dropped with a note the agent sees next turn; nothing
here can choose *who* acts (always the agent itself) or bypass governance.
Note that the catalog check is about shape only: an agent may still ask for
a permission it does not hold, and ChainGuard, not this parser, refuses it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re

from .catalog import PERMISSIONS, ROLES

MAX_ACTIONS = 4
MAX_TEXT = 600
NAME = re.compile(r"[a-z][a-z0-9-]{0,23}")
ORDER = re.compile(r"order-[0-9]{1,4}")


@dataclass
class Decision:
    say: str = ""
    actions: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _text(value, limit=MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def extract_json(raw: str):
    """First balanced JSON object in the text (models sometimes add prose or ``` fences)."""
    if not isinstance(raw, str):
        raise ValueError("no text")
    start = raw.find("{")
    while start != -1:
        depth, in_string, escape = 0, False, False
        for index in range(start, len(raw)):
            char = raw[index]
            if in_string:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        value = json.loads(raw[start:index + 1])
                    except ValueError:
                        break
                    if isinstance(value, dict):
                        return value
                    break
        start = raw.find("{", start + 1)
    raise ValueError("no JSON object found")


def parse_decision(raw: str) -> Decision:
    try:
        data = extract_json(raw)
    except ValueError:
        return Decision(say=_text(raw, 300), actions=[{"type": "wait"}],
                        problems=["reply was not a JSON object; reply with ONLY the JSON object"])
    decision = Decision(say=_text(data.get("say")))
    actions = data.get("actions", [])
    if isinstance(actions, dict):
        actions = [actions]
    if not isinstance(actions, list):
        decision.problems.append("'actions' must be a list")
        actions = []
    if len(actions) > MAX_ACTIONS:
        decision.problems.append(f"only the first {MAX_ACTIONS} actions are used per turn")
    for number, action in enumerate(actions[:MAX_ACTIONS], start=1):
        checked, problem = _check(action)
        if problem:
            decision.problems.append(f"action {number}: {problem}")
        if checked:
            decision.actions.append(checked)
    if not decision.actions:
        decision.actions.append({"type": "wait"})
    return decision


def _check(action) -> tuple[dict | None, str | None]:
    if not isinstance(action, dict):
        return None, "must be an object"
    kind = action.get("type")
    if kind == "do":
        permission = action.get("permission")
        if permission not in PERMISSIONS or permission == "CREATE_AGENT":
            return None, f"unknown permission {permission!r} (use one of {', '.join(p for p in PERMISSIONS if p != 'CREATE_AGENT')})"
        order = action.get("order")
        if order is not None and (not isinstance(order, str) or not ORDER.fullmatch(order)):
            return None, f"order must look like 'order-12', got {order!r}"
        return {"type": "do", "permission": permission, "order": order}, None
    if kind == "hire":
        name, role = action.get("name"), action.get("role")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            return None, "name must be 1-24 lowercase letters, digits or '-', starting with a letter"
        if role not in ROLES:
            return None, f"role must be one of {', '.join(ROLES)}"
        permissions = action.get("permissions", [])
        if not isinstance(permissions, list) or not permissions or any(p not in PERMISSIONS for p in permissions):
            return None, f"permissions must be a non-empty list drawn from {', '.join(PERMISSIONS)}"
        task = _text(action.get("task"))
        if not task:
            return None, "a hire needs a task"
        return {"type": "hire", "name": name, "role": role, "task": task,
                "permissions": list(dict.fromkeys(permissions))[:len(PERMISSIONS)]}, None
    if kind == "tell":
        to, text = action.get("to"), _text(action.get("text"))
        if not isinstance(to, str) or not to or not text:
            return None, "tell needs 'to' and 'text'"
        return {"type": "tell", "to": to[:100], "text": text}, None
    if kind == "wait":
        return {"type": "wait"}, None
    if kind == "done":
        return {"type": "done", "summary": _text(action.get("summary")) or "done"}, None
    return None, f"unknown action type {kind!r} (use do, hire, tell, wait or done)"

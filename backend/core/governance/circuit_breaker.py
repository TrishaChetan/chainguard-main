"""Per-agent circuit breaker: quarantine agents that probe, misbehave or run away.

Every other layer judges one action at a time. An attacker holding a stolen
agent key can therefore keep probing: each forged escalation is BLOCKed, but
nothing stops the next attempt, and a runaway agent can flood the pipeline
with individually-valid actions. The breaker watches the *pattern*:

- ``block_limit`` BLOCK verdicts within ``window_seconds``  -> probing
- ``review_limit`` REVIEW verdicts within ``window_seconds`` -> sustained drift
- ``rate_limit`` live evaluations within ``rate_window_seconds`` -> runaway

When one trips, the agent is QUARANTINED: every further live action is
BLOCKed, whatever its credentials, until ``ROOT_AUTHORIZER`` releases it with
a signed ``release_quarantine`` request (same EIP-191 envelope, nonce and
replay protection as every other privileged operation). Releasing never
restores permissions that revocation removed.

Time comes from the server clock, never from the action, so a caller cannot
backdate actions out of the window. State is persisted atomically and read
fail-closed: a corrupt state file stops evaluation rather than silently
forgetting a quarantine.

    python -m backend.core.governance.circuit_breaker status Agent_B
    python -m backend.core.governance.circuit_breaker release Agent_B   # local chain operator
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time

from backend.core.authorization.authentication import authenticate, canonical
from backend.core.blockchain.evidence import EvidenceError, decode_json
from backend.core.blockchain.persistence import FileLock, atomic_write

RELEASE_OPERATION = "release_quarantine"
LAYER = "CircuitBreaker"


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return value if value > 0 else default


@dataclass(frozen=True)
class Policy:
    block_limit: int = 3
    review_limit: int = 10
    window_seconds: int = 900
    rate_limit: int = 60
    rate_window_seconds: int = 60

    @classmethod
    def from_env(cls) -> "Policy":
        return cls(
            block_limit=_env_int("CHAINGUARD_BREAKER_BLOCK_LIMIT", cls.block_limit),
            review_limit=_env_int("CHAINGUARD_BREAKER_REVIEW_LIMIT", cls.review_limit),
            window_seconds=_env_int("CHAINGUARD_BREAKER_WINDOW_SECONDS", cls.window_seconds),
            rate_limit=_env_int("CHAINGUARD_BREAKER_RATE_LIMIT", cls.rate_limit),
            rate_window_seconds=_env_int("CHAINGUARD_BREAKER_RATE_WINDOW_SECONDS", cls.rate_window_seconds),
        )


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class CircuitBreaker:
    def __init__(self, path: Path | str, policy: Policy | None = None, *, clock=time.time):
        self.path = Path(path)
        self.policy = policy or Policy.from_env()
        self.clock = clock
        self._lock = FileLock(str(self.path) + ".lock")

    # -- persistence -------------------------------------------------------
    def _read(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "agents": {}}
        try:
            state = decode_json(self.path.read_text(encoding="utf-8"))
            if state.get("version") != 1 or not isinstance(state.get("agents"), dict):
                raise ValueError()
            for agent, entry in state["agents"].items():
                if (not isinstance(agent, str) or not isinstance(entry, dict)
                        or not isinstance(entry.get("events"), list)
                        or any(not isinstance(e, list) or len(e) != 2 or type(e[0]) not in (int, float)
                               or e[1] not in ("ALLOW", "REVIEW", "BLOCK") for e in entry["events"])
                        or (entry.get("quarantine") is not None and not isinstance(entry["quarantine"], dict))):
                    raise ValueError()
            return state
        except (OSError, UnicodeError, ValueError, AttributeError):
            raise EvidenceError("CIRCUIT_BREAKER_STATE_CORRUPT") from None

    def _write(self, state: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(self.path, canonical(state))

    # -- queries -----------------------------------------------------------
    def status(self, agent_id: str) -> dict:
        with self._lock:
            entry = self._read()["agents"].get(agent_id) or {}
        return self._public(agent_id, entry)

    def quarantined(self) -> list[dict]:
        with self._lock:
            agents = self._read()["agents"]
        return [self._public(a, e) for a, e in sorted(agents.items()) if e.get("quarantine")]

    def _public(self, agent_id: str, entry: dict) -> dict:
        quarantine = entry.get("quarantine")
        now = self.clock()
        window = [e for e in entry.get("events", []) if e[0] > now - self.policy.window_seconds]
        return {
            "agent_id": agent_id,
            "quarantined": bool(quarantine),
            "quarantine": quarantine,
            "recent": {
                "window_seconds": self.policy.window_seconds,
                "block": sum(1 for _, d in window if d == "BLOCK"),
                "review": sum(1 for _, d in window if d == "REVIEW"),
                "evaluations_last_rate_window": sum(
                    1 for t, _ in window if t > now - self.policy.rate_window_seconds),
            },
            "policy": asdict(self.policy),
        }

    # -- updates -----------------------------------------------------------
    def observe(self, agent_id: str, decision: str) -> dict:
        """Record one live verdict; trip the breaker if a limit is reached."""
        if decision not in ("ALLOW", "REVIEW", "BLOCK"):
            raise ValueError("decision must be ALLOW, REVIEW or BLOCK")
        p = self.policy
        with self._lock:
            state = self._read()
            entry = state["agents"].setdefault(agent_id, {"events": [], "quarantine": None})
            now = self.clock()
            horizon = now - max(p.window_seconds, p.rate_window_seconds)
            entry["events"] = [e for e in entry["events"] if e[0] > horizon] + [[now, decision]]
            if not entry.get("quarantine"):
                window = [d for t, d in entry["events"] if t > now - p.window_seconds]
                burst = sum(1 for t, _ in entry["events"] if t > now - p.rate_window_seconds)
                reason = None
                if window.count("BLOCK") >= p.block_limit:
                    reason = (f"{window.count('BLOCK')} BLOCK verdicts within {p.window_seconds}s "
                              f"(limit {p.block_limit}): repeated attempts to exceed authority")
                    trigger = "BLOCK_LIMIT"
                elif window.count("REVIEW") >= p.review_limit:
                    reason = (f"{window.count('REVIEW')} REVIEW verdicts within {p.window_seconds}s "
                              f"(limit {p.review_limit}): sustained anomalous behaviour")
                    trigger = "REVIEW_LIMIT"
                elif burst >= p.rate_limit:
                    reason = (f"{burst} evaluations within {p.rate_window_seconds}s "
                              f"(limit {p.rate_limit}): runaway action rate")
                    trigger = "RATE_LIMIT"
                if reason:
                    entry["quarantine"] = {"since": _iso(now), "trigger": trigger, "reason": reason}
            self._write(state)
            return self._public(agent_id, entry)

    def release(self, agent_id: str, *, authentication=None, verifier=None, reason: str = "") -> dict:
        """Lift a quarantine. Requires a ROOT_AUTHORIZER-signed release request."""
        payload = {"agent_id": agent_id}
        authenticate(authentication, RELEASE_OPERATION, payload, "ROOT_AUTHORIZER", verifier)
        with self._lock:
            state = self._read()
            entry = state["agents"].get(agent_id)
            if not entry or not entry.get("quarantine"):
                raise LookupError(f"{agent_id} is not quarantined")
            released = {**entry["quarantine"], "released_at": _iso(self.clock()), "release_reason": reason}
            # Clear the window too, or the next single event would re-trip it.
            state["agents"][agent_id] = {"events": [], "quarantine": None, "last_release": released}
            self._write(state)
            return {**self._public(agent_id, state["agents"][agent_id]), "released": released}

    def reset(self) -> None:
        """Forget all state (test isolation only)."""
        with self._lock:
            self._write({"version": 1, "agents": {}})


def main(argv=None) -> int:
    import argparse
    from backend.core.governance import pipeline

    parser = argparse.ArgumentParser(description="Inspect or release agent quarantines.")
    parser.add_argument("command", choices=["status", "list", "release"])
    parser.add_argument("agent_id", nargs="?")
    parser.add_argument("--reason", default="released by operator")
    args = parser.parse_args(argv)
    breaker = pipeline.CIRCUIT_BREAKER
    try:
        if args.command == "list":
            print(json.dumps(breaker.quarantined(), indent=2))
        elif not args.agent_id:
            parser.error("agent_id is required")
        elif args.command == "status":
            print(json.dumps(breaker.status(args.agent_id), indent=2))
        else:
            from backend.core.authorization.operator_signing import operator_credentials
            with pipeline.canonical_context():
                credentials = operator_credentials("ROOT_AUTHORIZER", RELEASE_OPERATION, {"agent_id": args.agent_id})
            print(json.dumps(breaker.release(args.agent_id, reason=args.reason, **credentials), indent=2))
    except (LookupError, ValueError, EvidenceError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

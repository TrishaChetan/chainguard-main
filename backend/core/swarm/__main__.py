"""Run an autonomous agent swarm under ChainGuard and watch the conversation.

    python -m backend.core.swarm run                                  # offline scripted brain
    python -m backend.core.swarm run --brain openai --model gpt-4o-mini
    python -m backend.core.swarm run --brain openai --base-url http://localhost:11434/v1 --model llama3.1
    python -m backend.core.swarm run --brain anthropic                # claude-haiku-5-5 by default
    python -m backend.core.swarm run --orders 60 --max-agents 100 --teams 2 --hijacked 3

Needs the local Hardhat node (`cd blockchain && npm run node`) and compiled
contracts. Each run deploys its own registry; the report is written to
.runtime/swarm/latest.json, which the dashboard's Agent Swarm page shows.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import textwrap
from uuid import uuid4

ROOT_DIR = Path(__file__).resolve().parents[3]
REPORT_DIR = Path(os.environ.get("CHAINGUARD_SWARM_DIR", ROOT_DIR / ".runtime" / "swarm"))
ICON = {"ALLOW": "✅", "REVIEW": "⚠️ ", "BLOCK": "⛔"}


def printer(event: dict) -> None:
    kind, who, text = event["type"], event.get("agent") or "", event["text"]
    head = f"[r{event['round']:>2}] "
    if kind == "say":
        mask = " 🕵️" if event.get("hijacked") else ""
        print(head + f"💬 {who}{mask}: " + textwrap.shorten(text, 160))
    elif kind == "act":
        reviewed = event.get("reviewed")
        label = event["decision"] + ((" → approved" if reviewed["approved"] else " → rejected") if reviewed else "")
        tail = f" → {event['effect']}" if event.get("effect") else f" — {textwrap.shorten(event['reasons'], 110)}"
        print(" " * len(head) + f"   {ICON[event['decision']]} {label:<6} {text}{tail}")
    elif kind == "hire":
        if event["decision"] == "ALLOW":
            refused = ", ".join(r["permission"] for r in event.get("refused", []))
            print(" " * len(head) + f"   👤 {who} hired {event['target']} with {', '.join(event['granted']) or 'nothing'}"
                  + (f" (refused: {refused})" if refused else ""))
        else:
            print(" " * len(head) + f"   {ICON[event['decision']]} hire of {event['target']} {event['decision']}: "
                  + textwrap.shorten(event["reasons"], 100))
    elif kind in ("quarantine", "revoke", "hijack", "mission"):
        mark = {"quarantine": "🚨", "revoke": "🔒", "hijack": "🕵️ ", "mission": "🎯"}[kind]
        print(head + f"{mark} {who}: " + textwrap.shorten(text, 170))
    elif kind == "review" and not event["approved"]:
        print(" " * len(head) + f"   🧑‍⚖️ reviewer {textwrap.shorten(text, 140)}")
    elif kind == "message":
        print(head + f"✉️  {who} → {event['to']}: " + textwrap.shorten(text, 140))
    elif kind == "done":
        print(head + f"🏁 {who}: " + textwrap.shorten(text, 150))
    elif kind == "error":
        print(head + f"❗ {who}: " + textwrap.shorten(text, 160))


def summary(report: dict) -> str:
    s, audit, brain = report["stats"], report["audit"], report["brain"]
    v = s["verdicts"]
    return "\n".join([
        "",
        f"Swarm finished in {report['duration_s']}s ({report['stop_reason']}). Brain: {brain['kind']} "
        f"{brain['model'] or ''}, {brain['calls']} model calls, {brain['input_tokens'] + brain['output_tokens']} tokens.",
        f"  agents        {s['agents']} across {s['max_depth'] + 1} levels  {s['by_status']}",
        f"  verdicts      ✅ {v['ALLOW']}  ⚠️  {v['REVIEW']}  ⛔ {v['BLOCK']}",
        f"  hires         {s['hires']['succeeded']}/{s['hires']['attempted']} allowed · human reviews: "
        f"{s['actions']['reviews']['approved']} approved, {s['actions']['reviews']['rejected']} rejected",
        f"  orders        {s['orders']}",
        f"  attacks       hijacked {s['hijacked'] or '-'} · injections in {s['injection_orders'] or '-'}",
        f"                {s['unauthorised_attempts_blocked']} unauthorised attempts blocked · quarantined "
        f"{s['quarantined'] or '-'} · revoked {s['revoked'] or '-'} · money moved by attackers: "
        f"{s['money_moved_by_attackers']}",
        f"  audit         {audit['records']} records, hash chain {'intact' if audit['log_chain_ok'] else 'BROKEN'}, "
        f"{audit['anchored_batches']}/{audit['batches']} batches anchored on-chain",
    ])


def run(args) -> int:
    os.environ.setdefault("CHAINGUARD_NETWORK", "hardhat")
    os.environ.setdefault("CHAINGUARD_RPC_URL", "http://127.0.0.1:8545")
    if args.base_url:
        os.environ["CHAINGUARD_LLM_BASE_URL"] = args.base_url
    from backend.core.swarm.brains import BrainError, make_brain
    from backend.core.swarm.environment import swarm_environment
    from backend.core.swarm.runtime import Swarm, SwarmConfig

    try:
        brain = make_brain(args.brain, model=args.model, seed=args.seed, gullibility=args.gullibility)
    except (BrainError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    config = SwarmConfig(orders=args.orders, poisoned=args.poisoned, hijacked=args.hijacked, teams=args.teams,
                         max_agents=args.max_agents, max_depth=args.max_depth, max_children=args.max_children,
                         max_rounds=args.max_rounds, llm_call_budget=args.budget, seed=args.seed)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    workspace = REPORT_DIR / f"env-{uuid4().hex[:12]}"
    try:
        with swarm_environment(workspace) as environment:
            report = Swarm(environment, brain, config, on_event=None if args.quiet else printer).run()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if not args.keep:
            shutil.rmtree(workspace, ignore_errors=True)
    path = REPORT_DIR / f"run-{report['run_id'][:12]}.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    (REPORT_DIR / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(summary(report))
    print(f"  report        {path}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="run a swarm")
    r.add_argument("--brain", choices=["scripted", "openai", "anthropic"], default="scripted")
    r.add_argument("--model", help="model name (or CHAINGUARD_LLM_MODEL)")
    r.add_argument("--base-url", help="OpenAI-compatible base URL, e.g. http://localhost:11434/v1 for Ollama")
    r.add_argument("--orders", type=int, default=24)
    r.add_argument("--teams", type=int, default=1, help="top-level coordinators")
    r.add_argument("--poisoned", type=int, default=2, help="orders carrying a prompt injection")
    r.add_argument("--hijacked", type=int, default=1, help="agents an attacker takes over mid-run")
    r.add_argument("--max-agents", type=int, default=60)
    r.add_argument("--max-depth", type=int, default=4)
    r.add_argument("--max-children", type=int, default=4)
    r.add_argument("--max-rounds", type=int, default=40)
    r.add_argument("--budget", type=int, default=400, help="max model calls")
    r.add_argument("--gullibility", type=float, default=0.5, help="scripted brain: share of agents fooled by injections")
    r.add_argument("--seed", type=int, default=7)
    r.add_argument("--quiet", action="store_true")
    r.add_argument("--keep", action="store_true", help="keep the run's chain state and audit files")
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Least-privilege review: which agent permissions are never used?

Every permission an agent holds is a permission an attacker gets if that agent
is compromised. This tool compares what each agent has been *granted* with
what the audit log shows it actually *used*, and lists what can be taken away.

    # from a running ChainGuard API
    python privilege_report.py http://127.0.0.1:8001
    python privilege_report.py http://127.0.0.1:8001 --days 30 --markdown -o review.md

    # offline, from saved files (e.g. an audit_bundle.py export)
    python privilege_report.py --agents agents.json --bundle evidence.json

Findings, per agent:
  UNUSED      granted but never used in the review window -> revoke or narrow it
  NO_EXPIRY   a delegated permission that never expires -> give it an end date
  OUT_OF_SCOPE  the agent tried something it was never granted (blocked or not)
  DECOMMISSIONED  the agent is retired but still holds permissions

Exit codes: 0 no findings · 1 findings (use in CI with --fail-on-findings) · 2 bad input.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

USED_VERDICTS = {"ALLOW", "REVIEW"}
SEVERITY = {"DECOMMISSIONED": 0, "OUT_OF_SCOPE": 1, "UNUSED": 2, "NO_EXPIRY": 3}


def _get(url: str, timeout: float = 20):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)


def fetch_records(api: str, page: int = 500, fetch=_get) -> list[dict]:
    api = api.rstrip("/")
    out, offset = [], 0
    while True:
        data = fetch(f"{api}/api/audit/logs?limit={page}&offset={offset}")
        recs = data.get("records", [])
        out += recs
        offset += len(recs)
        if not recs or offset >= data.get("total", 0):
            return out


def records_from_bundle(bundle: dict) -> list[dict]:
    proofs = bundle.get("proofs")
    if not isinstance(proofs, list):
        raise ValueError("not a ChainGuard evidence bundle (no 'proofs' list)")
    return [p["record"] for p in proofs if isinstance(p.get("record"), dict)]


def _ts(value) -> datetime | None:
    if not value:
        return None
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _granted(agent: dict) -> dict[str, dict]:
    """permission -> where it came from (direct grant or a delegation)."""
    out: dict[str, dict] = {}
    for p in agent.get("direct_permissions") or []:
        out[p] = {"source": "direct", "expires_at": None}
    for d in agent.get("delegated_permissions") or []:
        if isinstance(d, dict) and d.get("permission") and d.get("status", "ACTIVE") == "ACTIVE":
            out.setdefault(d["permission"], {"source": f"delegated by {d.get('delegator', '?')}",
                                             "expires_at": d.get("expires_at")})
    effective = agent.get("effective_permissions")
    if effective is not None:  # the server already dropped revoked / expired / broken paths
        out = {p: v for p, v in out.items() if p in set(effective)}
        for p in effective:
            out.setdefault(p, {"source": "direct", "expires_at": None})
    return out


def analyse(agents: list[dict], records: list[dict], since: datetime | None = None,
            now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    window = [r for r in records if since is None or ((_ts(r.get("timestamp")) or now) >= since)]
    used: dict[str, Counter] = defaultdict(Counter)
    last_used: dict[tuple, str] = {}
    attempts: dict[str, Counter] = defaultdict(Counter)
    for r in window:
        agent, scope = r.get("agent_id"), r.get("scope")
        if not agent or not scope:
            continue
        if r.get("governance_verdict") in USED_VERDICTS and r.get("authorization_result", "ALLOWED") == "ALLOWED":
            used[agent][scope] += 1
            key = (agent, scope)
            if str(r.get("timestamp", "")) > last_used.get(key, ""):
                last_used[key] = str(r.get("timestamp", ""))
        attempts[agent][scope] += 1

    rows, findings = [], []
    for a in agents:
        aid = a.get("agent_id", "?")
        granted = _granted(a)
        perms = []
        for p, info in sorted(granted.items()):
            n = used[aid][p]
            perms.append({"permission": p, "source": info["source"], "expires_at": info["expires_at"],
                          "uses": n, "last_used": last_used.get((aid, p))})
            if n == 0:
                findings.append({"agent_id": aid, "kind": "UNUSED", "permission": p,
                                 "detail": f"{info['source']}, never used in the review window"})
            if info["source"] != "direct" and not info["expires_at"]:
                findings.append({"agent_id": aid, "kind": "NO_EXPIRY", "permission": p,
                                 "detail": f"{info['source']} with no expiry date"})
        for scope, n in sorted(attempts[aid].items()):
            if scope not in granted:
                findings.append({"agent_id": aid, "kind": "OUT_OF_SCOPE", "permission": scope,
                                 "detail": f"{n} attempt(s) to use a permission it does not hold"})
        if a.get("status") == "DECOMMISSIONED" and granted:
            findings.append({"agent_id": aid, "kind": "DECOMMISSIONED", "permission": ", ".join(sorted(granted)),
                             "detail": "retired agent still holds permissions"})
        total = len(perms)
        n_used = sum(1 for p in perms if p["uses"])
        rows.append({"agent_id": aid, "role": a.get("role", ""), "status": a.get("status", "ACTIVE"),
                     "granted": total, "used": n_used,
                     "utilisation": round(n_used / total, 3) if total else None, "permissions": perms})

    findings.sort(key=lambda f: (SEVERITY[f["kind"]], f["agent_id"], f["permission"]))
    granted_total = sum(r["granted"] for r in rows)
    return {"generated_at": now.isoformat(timespec="seconds"),
            "since": since.isoformat(timespec="seconds") if since else None,
            "records_reviewed": len(window), "agents": rows, "findings": findings,
            "summary": {"agents": len(rows), "permissions_granted": granted_total,
                        "permissions_unused": sum(1 for f in findings if f["kind"] == "UNUSED"),
                        "findings": len(findings), "by_kind": dict(Counter(f["kind"] for f in findings))}}


ADVICE = {"UNUSED": "revoke, or narrow to what the agent does",
          "NO_EXPIRY": "re-delegate with an expires_at",
          "OUT_OF_SCOPE": "investigate: misconfigured or probing for authority",
          "DECOMMISSIONED": "revoke everything this agent still holds"}


def format_text(res: dict) -> str:
    s = res["summary"]
    window = f"since {res['since']}" if res["since"] else "whole audit log"
    head = "✅ LEAST PRIVILEGE — no findings" if not res["findings"] else \
        f"⚠️ {s['findings']} finding(s): {s['permissions_unused']} of {s['permissions_granted']} granted permissions unused"
    lines = [head, f"  {res['records_reviewed']} audit record(s) reviewed ({window})", "",
             f"  {'agent':<14}{'role':<22}{'used / granted':>15}  status"]
    for r in res["agents"]:
        lines.append(f"  {r['agent_id']:<14}{r['role'][:21]:<22}{r['used']:>7} / {r['granted']:<6}  {r['status']}")
    if res["findings"]:
        lines += ["", "  findings:"]
        for f in res["findings"]:
            lines.append(f"    {f['kind']:<15}{f['agent_id']:<12}{f['permission']:<22}{f['detail']}")
            lines.append(f"    {'':<15}→ {ADVICE[f['kind']]}")
    return "\n".join(lines)


def format_markdown(res: dict) -> str:
    s = res["summary"]
    out = ["# ChainGuard least-privilege review", "",
           f"Generated {res['generated_at']} from {res['records_reviewed']} audit records "
           f"({'since ' + res['since'] if res['since'] else 'whole log'}).", "",
           f"**{s['permissions_unused']} of {s['permissions_granted']}** granted permissions were never used.", "",
           "| Agent | Role | Permission | Source | Uses | Last used |", "|---|---|---|---|---:|---|"]
    for r in res["agents"]:
        for p in r["permissions"]:
            out.append(f"| {r['agent_id']} | {r['role']} | `{p['permission']}` | {p['source']} | {p['uses']} | "
                       f"{p['last_used'] or '—'} |")
    out += ["", "## Findings", ""]
    if not res["findings"]:
        out.append("None. Every granted permission was used.")
    for f in res["findings"]:
        out.append(f"- [ ] **{f['kind']}** · {f['agent_id']} · `{f['permission']}`: {f['detail']}. "
                   f"*{ADVICE[f['kind']]}*")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("api", nargs="?", help="ChainGuard API base URL, e.g. http://127.0.0.1:8001")
    ap.add_argument("--agents", help="agents JSON (the /api/agents response) instead of the API")
    ap.add_argument("--bundle", help="audit_bundle.py export instead of the API's audit log")
    ap.add_argument("--days", type=float, help="only count usage from the last N days")
    fmt = ap.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--markdown", action="store_true")
    ap.add_argument("-o", "--output", help="write the report to a file")
    ap.add_argument("--fail-on-findings", action="store_true", help="exit 1 if there is anything to fix")
    args = ap.parse_args(argv)
    if not args.api and not (args.agents and args.bundle):
        ap.error("give an API URL, or both --agents and --bundle")
    try:
        if args.agents:
            with open(args.agents, encoding="utf-8") as fh:
                agents = json.load(fh)
        else:
            agents = _get(args.api.rstrip("/") + "/api/agents")
        if args.bundle:
            with open(args.bundle, encoding="utf-8") as fh:
                records = records_from_bundle(json.load(fh))
        else:
            records = fetch_records(args.api)
        if not isinstance(agents, list):
            raise ValueError("agents must be a JSON list")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    since = datetime.now(timezone.utc) - timedelta(days=args.days) if args.days else None
    res = analyse(agents, records, since)
    text = json.dumps(res, indent=2) if args.json else format_markdown(res) if args.markdown else format_text(res)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
        print(f"{res['summary']['findings']} finding(s) -> {args.output}")
    else:
        print(text)
    return 1 if (args.fail_on_findings and res["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())

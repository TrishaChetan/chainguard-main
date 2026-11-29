"""privilege_report.py: granted vs used permissions, from the audit log."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

import privilege_report as pr  # noqa: E402

NOW = datetime(2026, 11, 29, 12, tzinfo=timezone.utc)
AGENTS = [
    {"agent_id": "Agent_B", "role": "Purchase Agent", "status": "ACTIVE",
     "direct_permissions": ["READ_CATALOG", "CREATE_ORDER"], "delegated_permissions": [],
     "effective_permissions": ["READ_CATALOG", "CREATE_ORDER"]},
    {"agent_id": "Agent_C", "role": "Payment Agent", "status": "ACTIVE",
     "direct_permissions": ["PROCESS_PAYMENT"],
     "delegated_permissions": [{"permission": "REFUND", "delegator": "Agent_A", "expires_at": None,
                                "status": "ACTIVE"}],
     "effective_permissions": ["PROCESS_PAYMENT", "REFUND"]},
    {"agent_id": "Agent_D", "role": "Verification Agent", "status": "DECOMMISSIONED",
     "direct_permissions": ["VERIFY_ORDER"], "delegated_permissions": [],
     "effective_permissions": ["VERIFY_ORDER"]},
]


def rec(agent, scope, verdict="ALLOW", auth="ALLOWED", ts="2026-11-28T10:00:00Z"):
    return {"agent_id": agent, "scope": scope, "governance_verdict": verdict,
            "authorization_result": auth, "timestamp": ts}


RECORDS = [
    rec("Agent_B", "CREATE_ORDER"), rec("Agent_B", "CREATE_ORDER", ts="2026-11-29T09:00:00Z"),
    rec("Agent_B", "READ_CATALOG", "REVIEW"),
    rec("Agent_C", "PROCESS_PAYMENT"),
    rec("Agent_C", "REFUND", "BLOCK"),                          # blocked use does not count as use
    rec("Agent_B", "PROCESS_PAYMENT", "BLOCK", "DENIED"),      # probing outside its grant
]


def kinds(res):
    return {(f["kind"], f["agent_id"], f["permission"]) for f in res["findings"]}


def test_unused_no_expiry_out_of_scope_and_decommissioned():
    res = pr.analyse(AGENTS, RECORDS, now=NOW)
    assert kinds(res) == {
        ("UNUSED", "Agent_C", "REFUND"),
        ("NO_EXPIRY", "Agent_C", "REFUND"),
        ("OUT_OF_SCOPE", "Agent_B", "PROCESS_PAYMENT"),
        ("UNUSED", "Agent_D", "VERIFY_ORDER"),
        ("DECOMMISSIONED", "Agent_D", "VERIFY_ORDER"),
    }
    b = next(r for r in res["agents"] if r["agent_id"] == "Agent_B")
    assert (b["used"], b["granted"], b["utilisation"]) == (2, 2, 1.0)
    order = next(p for p in b["permissions"] if p["permission"] == "CREATE_ORDER")
    assert order["uses"] == 2 and order["last_used"] == "2026-11-29T09:00:00Z"
    assert res["findings"][0]["kind"] == "DECOMMISSIONED"     # most urgent first


def test_review_window_ignores_old_usage():
    since = datetime(2026, 11, 29, tzinfo=timezone.utc)
    res = pr.analyse(AGENTS, RECORDS, since=since, now=NOW)
    assert res["records_reviewed"] == 1
    assert ("UNUSED", "Agent_B", "READ_CATALOG") in kinds(res)
    assert ("UNUSED", "Agent_B", "CREATE_ORDER") not in kinds(res)


def test_effective_permissions_win_over_raw_grants():
    agents = json.loads(json.dumps(AGENTS))
    agents[1]["effective_permissions"] = ["PROCESS_PAYMENT"]   # REFUND was revoked upstream
    res = pr.analyse(agents, RECORDS, now=NOW)
    assert not any(f["permission"] == "REFUND" and f["kind"] in ("UNUSED", "NO_EXPIRY") for f in res["findings"])


def test_cli_offline_markdown_and_exit_codes(tmp_path, capsys):
    a, b = tmp_path / "agents.json", tmp_path / "bundle.json"
    a.write_text(json.dumps(AGENTS))
    b.write_text(json.dumps({"proofs": [{"record": r} for r in RECORDS]}))
    assert pr.main(["--agents", str(a), "--bundle", str(b)]) == 0
    assert "finding(s)" in capsys.readouterr().out
    out = tmp_path / "review.md"
    assert pr.main(["--agents", str(a), "--bundle", str(b), "--markdown", "-o", str(out),
                    "--fail-on-findings"]) == 1
    md = out.read_text()
    assert "| Agent_B | Purchase Agent | `CREATE_ORDER` | direct | 2 |" in md and "- [ ] **UNUSED**" in md
    b.write_text("{}")
    assert pr.main(["--agents", str(a), "--bundle", str(b)]) == 2


def test_fetch_records_pages_through_the_api():
    pages = {0: {"total": 3, "records": RECORDS[:2]}, 2: {"total": 3, "records": RECORDS[2:3]}}

    def fake(url):
        return pages[int(url.split("offset=")[1])]
    assert len(pr.fetch_records("http://x", page=2, fetch=fake)) == 3

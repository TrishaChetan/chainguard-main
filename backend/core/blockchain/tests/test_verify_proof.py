"""The standalone verify_proof.py must accept genuine proofs and reject edits."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

import verify_proof  # noqa: E402
from backend.core.blockchain.audit_log import hash_record  # noqa: E402
from backend.core.blockchain.merkle import build_merkle_tree, generate_merkle_proof  # noqa: E402

RECORDS = [{"action_id": f"act-{i}", "agent_id": f"agent-{i % 3}", "operation": "transfer",
            "verdict": ["ALLOW", "REVIEW", "BLOCK"][i % 3], "timestamp": f"2026-11-17T10:00:0{i}Z"}
           for i in range(5)]  # odd count exercises the duplicated last node


def api_proof(i, records=RECORDS):
    leaves = [hash_record(r) for r in records]
    root = build_merkle_tree(leaves)["root"]
    return {"action_id": records[i]["action_id"], "record": records[i], "record_hash": leaves[i],
            "proof_siblings": generate_merkle_proof(leaves, i), "batch_id": f"batch:{root}",
            "leaf_index": i, "leaf_count": len(records),
            "result": "VERIFIED", "blockchain": {"contract_address": "0x" + "11" * 20}}


def legacy_proof(i, records=RECORDS):
    """What servers before leaf_index/leaf_count returned."""
    proof = api_proof(i, records)
    del proof["leaf_index"], proof["leaf_count"]
    return proof


@pytest.mark.parametrize("i", range(5))
def test_every_leaf_verifies_offline(i):
    verdict, steps = verify_proof.verify(api_proof(i))
    assert verdict == "UNCHECKED", steps.render()
    assert all(ok is not False for ok, _ in steps.steps)


def test_single_record_batch():
    verdict, _ = verify_proof.verify(api_proof(0, RECORDS[:1]))
    assert verdict == "UNCHECKED"


def test_edited_record_is_rejected():
    proof = api_proof(2)
    edited = dict(proof["record"], verdict="ALLOW")
    assert verify_proof.verify(proof, record=edited)[0] == "TAMPERED"
    proof["record"]["operation"] = "withdraw"
    assert verify_proof.verify(proof)[0] == "TAMPERED"


def test_wrong_proof_is_rejected():
    proof = api_proof(1)
    proof["proof_siblings"][0]["position"] = "left" if proof["proof_siblings"][0]["position"] == "right" else "right"
    assert verify_proof.verify(proof)[0] == "TAMPERED"
    proof = api_proof(1)
    proof["batch_id"] = "batch:0x" + "ab" * 32
    assert verify_proof.verify(proof)[0] == "TAMPERED"
    proof = api_proof(1)
    proof["record"] = RECORDS[3]
    assert verify_proof.verify(proof)[0] == "TAMPERED"


def test_pending_record():
    proof = {"action_id": "act-9", "record": {"action_id": "act-9"}, "proof_siblings": [], "batch_id": None}
    assert verify_proof.verify(proof)[0] == "PENDING"


def test_onchain_root_compared(monkeypatch):
    proof = api_proof(4)
    root = proof["batch_id"].split(":", 1)[1]
    monkeypatch.setattr(verify_proof, "onchain_batch", lambda rpc, addr, bid: {"root": root, "log_count": 5})
    assert verify_proof.verify(proof, rpc="http://chain")[0] == "VERIFIED"
    monkeypatch.setattr(verify_proof, "onchain_batch", lambda rpc, addr, bid: {"root": "0x" + "00" * 32, "log_count": 5})
    assert verify_proof.verify(proof, rpc="http://chain")[0] == "TAMPERED"
    monkeypatch.setattr(verify_proof, "onchain_batch", lambda rpc, addr, bid: None)
    assert verify_proof.verify(proof, rpc="http://chain")[0] == "TAMPERED"

    def down(*a):
        raise ConnectionError("refused")
    monkeypatch.setattr(verify_proof, "onchain_batch", down)
    assert verify_proof.verify(proof, rpc="http://chain")[0] == "UNCHECKED"   # outage is not tampering


def test_shape_is_checked_index_count_and_positions():
    for bad in ({"leaf_index": 5}, {"leaf_index": -1}, {"leaf_count": 4}, {"leaf_count": 9},
                {"leaf_index": True}, {"leaf_index": None}):
        proof = dict(api_proof(2), **bad)
        assert verify_proof.verify(proof)[0] == "TAMPERED", bad
    proof = api_proof(2)
    proof["proof_siblings"] = proof["proof_siblings"] + [{"hash": "0x" + "00" * 32, "position": "right"}]
    assert verify_proof.verify(proof)[0] == "TAMPERED"
    proof = api_proof(2)
    proof["proof_siblings"] = proof["proof_siblings"][:-1]
    assert verify_proof.verify(proof)[0] == "TAMPERED"


def test_unpaired_leaf_must_pair_with_itself():
    proof = api_proof(4)                                   # 5th of 5: unpaired on level 0
    assert proof["proof_siblings"][0]["hash"] == proof["record_hash"]
    proof["proof_siblings"][0]["hash"] = "0x" + "77" * 32
    assert verify_proof.verify(proof)[0] == "TAMPERED"


def test_phantom_duplicate_leaf_is_caught_against_anchored_count(monkeypatch):
    # [r0..r4] and [r0..r4, r4] share a root because the last node is
    # duplicated. A proof claiming a 6-record batch must lose to logCount=5.
    six = RECORDS + [RECORDS[4]]
    proof = api_proof(5, six)
    assert proof["batch_id"] == api_proof(0)["batch_id"]
    assert verify_proof.verify(proof)[0] == "UNCHECKED"     # Merkle maths alone can't tell
    root = proof["batch_id"].split(":", 1)[1]
    monkeypatch.setattr(verify_proof, "onchain_batch", lambda rpc, addr, bid: {"root": root, "log_count": 5})
    verdict, steps = verify_proof.verify(proof, rpc="http://chain")
    assert verdict == "TAMPERED" and "proof claims 6" in steps.render()


def test_legacy_proofs_still_verify_but_strict_mode_refuses_them():
    verdict, steps = verify_proof.verify(legacy_proof(3))
    assert verdict == "UNCHECKED" and "shape was not checked" in steps.render()
    assert verify_proof.verify(legacy_proof(3), strict=True)[0] == "TAMPERED"
    assert verify_proof.verify(api_proof(3), strict=True)[0] == "UNCHECKED"


def test_cli_exit_codes(tmp_path, capsys):
    good = tmp_path / "proof.json"
    good.write_text(json.dumps(api_proof(0)))
    assert verify_proof.main([str(good)]) == 0
    assert "Merkle proof valid" in capsys.readouterr().out
    bad = tmp_path / "record.json"
    bad.write_text(json.dumps(dict(RECORDS[0], verdict="BLOCK")))
    assert verify_proof.main([str(good), "--record", str(bad), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "TAMPERED"
    assert verify_proof.main([str(tmp_path / "missing.json")]) == 2

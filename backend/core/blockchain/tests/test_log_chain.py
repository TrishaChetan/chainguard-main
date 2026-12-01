"""Hash-chained audit log: deletions, reordering and truncation are detectable."""

import json
from pathlib import Path
import sys
import tempfile
from unittest import TestCase

from backend.core.blockchain import log_chain
from backend.core.blockchain.audit_log import AuditLogStore, canonicalize_record, hash_record
from backend.core.blockchain.merkle import build_merkle_tree, generate_merkle_proof
from backend.core.blockchain.tests.test_audit_log import sample_record

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
import audit_bundle  # noqa: E402

TEMP_ROOT = ROOT / ".runtime"
TEMP_ROOT.mkdir(exist_ok=True)


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


class ChainedStoreTests(TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.path = Path(self.folder.name) / "audit.jsonl"
        self.store = AuditLogStore(self.path)
        self.records = [self.store.append(sample_record(action_id=f"audit:{i}")) for i in range(6)]

    def tearDown(self):
        self.folder.cleanup()

    def rewrite(self, records):
        self.path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n"
                                     for r in records), encoding="utf-8")

    def test_every_record_links_to_its_predecessor(self):
        self.assertEqual(self.records[0]["metadata"]["log_chain"],
                         {"sequence": 0, "previous_hash": log_chain.GENESIS_HASH})
        for i in range(1, 6):
            self.assertEqual(self.records[i]["metadata"]["log_chain"],
                             {"sequence": i, "previous_hash": hash_record(self.records[i - 1])})
        result = self.store.verify_chain()
        self.assertTrue(result["ok"] and result["complete_from_genesis"])
        self.assertEqual(result["chained_records"], 6)

    def test_original_metadata_is_preserved(self):
        self.assertEqual(self.records[2]["metadata"]["source_action_id"], "source-1")
        self.assertEqual(self.store.get("audit:2"), self.records[2])

    def test_deleting_a_record_is_a_gap(self):
        self.rewrite(self.records[:2] + self.records[3:])
        result = self.store.verify_chain()
        self.assertFalse(result["ok"])
        self.assertEqual([(f["kind"], f["from_sequence"], f["to_sequence"]) for f in result["findings"]],
                         [("GAP", 2, 2)])

    def test_deleting_the_first_records_is_a_gap(self):
        self.rewrite(self.records[2:])
        findings = self.store.verify_chain()["findings"]
        self.assertEqual([(f["kind"], f["from_sequence"], f["to_sequence"]) for f in findings], [("GAP", 0, 1)])

    def test_relinking_after_deletion_changes_the_anchored_leaf(self):
        # An attacker who deletes #2 and patches #3 to hide the gap must change
        # #3's content, so #3 no longer matches the leaf in its anchored batch.
        anchored_leaves = [hash_record(r) for r in self.records]
        anchored_root = build_merkle_tree(anchored_leaves)["root"]
        patched = json.loads(json.dumps(self.records[3]))
        patched["metadata"]["log_chain"] = {"sequence": 2, "previous_hash": hash_record(self.records[1])}
        self.assertNotEqual(hash_record(patched), anchored_leaves[3])
        leaves = anchored_leaves[:2] + [hash_record(patched)] + anchored_leaves[4:]
        self.assertNotEqual(build_merkle_tree(leaves)["root"], anchored_root)

    def test_reordering_is_detected(self):
        swapped = self.records[:]
        swapped[2], swapped[3] = swapped[3], swapped[2]
        self.rewrite(swapped)
        findings = self.store.verify_chain()["findings"]
        self.assertEqual([(f["kind"], f["sequence"]) for f in findings], [("OUT_OF_ORDER", 2)])
        # Renumbering to match the new order breaks the hash links instead.
        renumbered = json.loads(json.dumps(swapped))
        for i, record in enumerate(renumbered):
            record["metadata"]["log_chain"]["sequence"] = i
        self.rewrite(renumbered)
        kinds = {f["kind"] for f in self.store.verify_chain()["findings"]}
        self.assertIn("BROKEN_LINK", kinds)

    def test_editing_an_earlier_record_breaks_the_next_link(self):
        edited = json.loads(json.dumps(self.records))
        edited[1]["governance_verdict"] = "BLOCK"
        self.rewrite(edited)
        findings = self.store.verify_chain()["findings"]
        self.assertEqual([(f["kind"], f["sequence"]) for f in findings], [("BROKEN_LINK", 2)])

    def test_appending_after_tampering_cannot_launder_the_gap(self):
        self.rewrite(self.records[:2] + self.records[3:])
        self.store.append(sample_record(action_id="audit:new"))
        self.assertIn("GAP", {f["kind"] for f in self.store.verify_chain()["findings"]})

    def test_caller_supplied_link_is_replaced_not_trusted(self):
        forged = sample_record(action_id="audit:forged")
        forged["metadata"] = {**forged["metadata"],
                              "log_chain": {"sequence": 2, "previous_hash": hash_record(self.records[1])}}
        stored = self.store.append(forged)
        self.assertEqual(stored["metadata"]["log_chain"],
                         {"sequence": 6, "previous_hash": hash_record(self.records[5])})
        self.assertEqual(self.store.get("audit:forged"), stored)
        self.assertTrue(self.store.verify_chain()["ok"])

    def test_truncation_is_caught_by_a_pinned_head(self):
        head = self.store.head()
        self.assertEqual(head, {"length": 6, "head_sequence": 5, "head_hash": hash_record(self.records[5])})
        self.assertTrue(self.store.verify_chain(expected_head=head)["ok"])
        self.rewrite(self.records[:4])
        self.assertTrue(self.store.verify_chain()["ok"])          # a chain alone cannot see this
        findings = self.store.verify_chain(expected_head=head)["findings"]
        self.assertEqual([f["kind"] for f in findings], ["TRUNCATED"])

    def test_rewritten_head_is_caught(self):
        head = self.store.head()
        edited = json.loads(json.dumps(self.records))
        edited[5]["target"] = "somewhere-else"
        self.rewrite(edited)
        findings = self.store.verify_chain(expected_head=head)["findings"]
        self.assertEqual([f["kind"] for f in findings], ["HEAD_MISMATCH"])


def chained(n):
    records = []
    for i in range(n):
        record = json.loads(canonicalize_record(sample_record(action_id=f"audit:{i}")))
        record["metadata"] = {"log_chain": log_chain.link_for(records, hash_record)}
        records.append(record)
    return records


class ChainVerifierTests(TestCase):
    def chain(self, n):
        return chained(n)

    def test_order_of_input_does_not_matter(self):
        records = self.chain(5)
        self.assertTrue(log_chain.verify_chain(list(reversed(records)), hash_record)["ok"])

    def test_front_deletion_is_caught_in_unordered_exports(self):
        records = self.chain(5)
        findings = log_chain.verify_chain(records[2:], hash_record)["findings"]
        self.assertEqual([(f["kind"], f["from_sequence"], f["to_sequence"]) for f in findings], [("GAP", 0, 1)])
        legacy = [json.loads(canonicalize_record(sample_record(action_id=f"legacy:{i}"))) for i in range(2)]
        after = []
        for i in range(3):
            record = json.loads(canonicalize_record(sample_record(action_id=f"new:{i}")))
            record["metadata"] = {"log_chain": log_chain.link_for(legacy + after, hash_record)}
            after.append(record)
        self.assertTrue(log_chain.verify_chain(legacy + after, hash_record)["ok"])
        self.assertFalse(log_chain.verify_chain(legacy[:1] + after, hash_record)["ok"])

    def test_legacy_records_are_not_tampering(self):
        legacy = [sample_record(action_id=f"legacy:{i}") for i in range(3)]
        result = log_chain.verify_chain(legacy, hash_record)
        self.assertTrue(result["ok"])
        self.assertEqual((result["legacy_records"], result["chained_records"]), (3, 0))
        self.assertFalse(result["complete_from_genesis"])

    def test_duplicate_sequence_and_bad_genesis(self):
        records = self.chain(3)
        clone = json.loads(json.dumps(records[1]))
        clone["target"] = "forged"
        records[0]["metadata"]["log_chain"]["previous_hash"] = "0x" + "11" * 32
        kinds = sorted(f["kind"] for f in log_chain.verify_chain(records + [clone], hash_record)["findings"])
        self.assertEqual(kinds, ["BAD_GENESIS", "BROKEN_LINK", "DUPLICATE_SEQUENCE"])

    def test_malformed_links_are_reported(self):
        records = self.chain(2)
        for bad in ({"sequence": -1, "previous_hash": log_chain.GENESIS_HASH},
                    {"sequence": "1", "previous_hash": log_chain.GENESIS_HASH},
                    {"sequence": 1, "previous_hash": "0x1234"},
                    {"sequence": 1, "previous_hash": "0x" + "AB" * 32},
                    {"sequence": 1, "previous_hash": log_chain.GENESIS_HASH, "extra": 1}):
            mutated = json.loads(json.dumps(records))
            mutated[1]["metadata"]["log_chain"] = bad
            kinds = [f["kind"] for f in log_chain.verify_chain(mutated, hash_record)["findings"]]
            self.assertEqual(kinds, ["MALFORMED"], bad)

    def test_multiple_gaps_are_grouped(self):
        records = self.chain(10)
        kept = [r for i, r in enumerate(records) if i not in (2, 3, 4, 7)]
        gaps = [(f["from_sequence"], f["to_sequence"])
                for f in log_chain.verify_chain(kept, hash_record)["findings"] if f["kind"] == "GAP"]
        self.assertEqual(gaps, [(2, 4), (7, 7)])


class BundleContinuityTests(TestCase):
    def bundle(self, records):
        leaves = [hash_record(r) for r in records]
        root = build_merkle_tree(leaves)["root"]
        proofs = [{"action_id": r["action_id"], "record": r, "proof_siblings": generate_merkle_proof(leaves, i),
                   "batch_id": f"batch:{root}"} for i, r in enumerate(records)]
        return {"bundle_version": "1.0", "source": "test", "exported_at": "now", "proofs": proofs}

    def test_dropped_batch_fails_even_though_every_proof_verifies(self):
        records = chained(9)
        first, dropped, last = records[:3], records[3:6], records[6:]
        whole = self.bundle(first)["proofs"] + self.bundle(dropped)["proofs"] + self.bundle(last)["proofs"]
        complete = {"bundle_version": "1.0", "source": "t", "exported_at": "now", "proofs": whole}
        self.assertTrue(audit_bundle.verify_bundle(complete)["ok"])

        without = {**complete, "proofs": self.bundle(first)["proofs"] + self.bundle(last)["proofs"]}
        result = audit_bundle.verify_bundle(without)
        self.assertEqual(result["totals"], {"UNCHECKED": 6})       # every surviving proof is fine...
        self.assertFalse(result["ok"])                               # ...but the log is incomplete
        self.assertEqual([f["kind"] for f in result["continuity"]["findings"]], ["GAP"])
        self.assertIn("RECORDS MISSING", audit_bundle.format_report(result, without))

    def test_expected_head_option(self):
        records = chained(4)
        pinned = audit_bundle.parse_head(f"3:{hash_record(records[3])}")
        self.assertTrue(audit_bundle.verify_bundle(self.bundle(records), expected_head=pinned)["ok"])
        self.assertFalse(audit_bundle.verify_bundle(self.bundle(records[:3]), expected_head=pinned)["ok"])
        with self.assertRaises(ValueError):
            audit_bundle.parse_head("three:0xabc")

    def test_export_records_the_head(self):
        records = chained(2)
        proofs = self.bundle(records)["proofs"]
        head = log_chain.chain_head(records, hash_record)

        def fetch(url):
            if "/api/audit/logs" in url:
                return {"total": 2, "records": [{"action_id": r["action_id"]} for r in records]}
            if url.endswith("/api/audit/chain"):
                return {"head": head}
            return next(p for p in proofs if url.endswith(p["action_id"].replace(":", "%3A") + "/proof"))
        exported = audit_bundle.export_bundle("http://api", fetch=fetch)
        self.assertEqual(exported["log_head"], head)
        self.assertIn("--expect-head 1:", audit_bundle.format_report(audit_bundle.verify_bundle(exported), exported))

"""Property-based tests: invariants that must hold for *every* input, not a few.

Hypothesis generates thousands of trees, proofs, records and logs and shrinks
any counterexample to a minimal one.
"""

import json
import random
from unittest import TestCase

from hypothesis import assume, given, settings, strategies as st

from backend.core.blockchain import log_chain
from backend.core.blockchain.audit_log import canonicalize_record, hash_record
from backend.core.blockchain.merkle import (
    build_merkle_tree, generate_merkle_proof, proof_depth, root_from_indexed_proof,
)

PROFILE = settings(max_examples=300, deadline=None)
digests = st.binary(min_size=32, max_size=32).map(lambda b: "0x" + b.hex())
trees = st.lists(digests, min_size=1, max_size=70)


@st.composite
def tree_and_index(draw):
    leaves = draw(trees)
    return leaves, draw(st.integers(0, len(leaves) - 1))


def fold(leaves, index, siblings, count=None):
    try:
        return root_from_indexed_proof(leaves[index], index, count or len(leaves), siblings)
    except ValueError:
        return None


class MerkleProperties(TestCase):
    @PROFILE
    @given(tree_and_index())
    def test_every_honest_proof_verifies(self, case):
        leaves, index = case
        proof = generate_merkle_proof(leaves, index)
        self.assertEqual(len(proof), proof_depth(len(leaves)))
        self.assertEqual(fold(leaves, index, proof), build_merkle_tree(leaves)["root"])

    @PROFILE
    @given(tree_and_index(), st.data())
    def test_any_single_sibling_change_is_rejected(self, case, data):
        leaves, index = case
        assume(len(leaves) > 1)
        root = build_merkle_tree(leaves)["root"]
        proof = generate_merkle_proof(leaves, index)
        level = data.draw(st.integers(0, len(proof) - 1))
        mutated = json.loads(json.dumps(proof))
        if data.draw(st.booleans()):
            mutated[level]["position"] = "left" if proof[level]["position"] == "right" else "right"
        else:
            replacement = data.draw(digests)
            assume(replacement != proof[level]["hash"])
            mutated[level]["hash"] = replacement
        self.assertNotEqual(fold(leaves, index, mutated), root)

    @PROFILE
    @given(tree_and_index(), st.data())
    def test_a_proof_is_valid_for_exactly_one_position(self, case, data):
        leaves, index = case
        assume(len(leaves) > 1)
        other = data.draw(st.integers(0, len(leaves) - 1).filter(lambda j: j != index))
        proof = generate_merkle_proof(leaves, index)
        try:
            root = root_from_indexed_proof(leaves[index], other, len(leaves), proof)
        except ValueError:
            return
        self.assertNotEqual(root, build_merkle_tree(leaves)["root"])

    @PROFILE
    @given(trees, st.data())
    def test_an_internal_node_cannot_pose_as_a_leaf(self, leaves, data):
        assume(len(leaves) > 1)
        tree = build_merkle_tree(leaves)
        level = data.draw(st.integers(1, len(tree["levels"]) - 1))
        node_index = data.draw(st.integers(0, len(tree["levels"][level]) - 1))
        node = tree["levels"][level][node_index]
        # The honest upper part of the path from that node to the root.
        upper = generate_merkle_proof(tree["levels"][level], node_index)
        try:
            root_from_indexed_proof(node, node_index, len(leaves), upper)
        except ValueError:
            return
        self.fail("an internal node was accepted as a leaf of the full-size batch")

    @PROFILE
    @given(tree_and_index())
    def test_wrong_depth_is_rejected(self, case):
        leaves, index = case
        proof = generate_merkle_proof(leaves, index)
        padding = {"hash": "0x" + "00" * 32, "position": "right"}
        self.assertIsNone(fold(leaves, index, proof + [padding]))
        if proof:
            self.assertIsNone(fold(leaves, index, proof[:-1]))


json_scalars = st.one_of(st.none(), st.booleans(), st.integers(-2**53, 2**53),
                         st.floats(allow_nan=False, allow_infinity=False), st.text(max_size=12))
json_values = st.recursive(json_scalars, lambda inner: st.one_of(
    st.lists(inner, max_size=4), st.dictionaries(st.text(max_size=6), inner, max_size=4)), max_leaves=12)


def shuffled(value, rng):
    if isinstance(value, dict):
        items = list(value.items())
        rng.shuffle(items)
        return {k: shuffled(v, rng) for k, v in items}
    if isinstance(value, list):
        return [shuffled(v, rng) for v in value]
    return value


class CanonicalJsonProperties(TestCase):
    @PROFILE
    @given(st.dictionaries(st.text(max_size=8), json_values, max_size=8), st.integers())
    def test_hash_ignores_key_order(self, record, seed):
        self.assertEqual(hash_record(record), hash_record(shuffled(record, random.Random(seed))))

    @PROFILE
    @given(st.dictionaries(st.text(max_size=8), json_values, max_size=8))
    def test_canonical_bytes_round_trip(self, record):
        encoded = canonicalize_record(record)
        self.assertEqual(canonicalize_record(json.loads(encoded)), encoded)

    @given(st.sampled_from([float("nan"), float("inf"), float("-inf")]))
    def test_non_finite_numbers_are_refused(self, number):
        with self.assertRaises(ValueError):
            canonicalize_record({"score": number})


def chained(n):
    records = []
    for i in range(n):
        records.append({"action_id": f"a{i}", "metadata": {"log_chain": log_chain.link_for(records, hash_record)}})
    return records


class LogChainProperties(TestCase):
    @PROFILE
    @given(st.integers(2, 40), st.data())
    def test_any_deletion_except_the_tail_is_detected(self, n, data):
        records = chained(n)
        removed = data.draw(st.sets(st.integers(0, n - 1), min_size=1, max_size=n - 1))
        kept = [r for i, r in enumerate(records) if i not in removed]
        only_tail = removed == set(range(n - len(removed), n))
        for positional in (True, False):        # stored log, and an exported bundle
            result = log_chain.verify_chain(kept, hash_record, positional=positional)
            self.assertEqual(result["ok"], only_tail, positional)
        # ...and a pinned head catches the tail case too.
        pinned = log_chain.chain_head(records, hash_record)
        self.assertFalse(log_chain.verify_chain(kept, hash_record, expected_head=pinned)["ok"])

    @PROFILE
    @given(st.integers(2, 30), st.data())
    def test_any_reordering_is_detected(self, n, data):
        records = chained(n)
        order = data.draw(st.permutations(range(n)))
        assume(list(order) != list(range(n)))
        result = log_chain.verify_chain([records[i] for i in order], hash_record, positional=True)
        self.assertFalse(result["ok"])

    @PROFILE
    @given(st.integers(1, 30), st.data())
    def test_editing_any_record_but_the_last_breaks_a_link(self, n, data):
        records = json.loads(json.dumps(chained(n)))
        assume(n > 1)
        target = data.draw(st.integers(0, n - 2))
        records[target]["action_id"] += "-edited"
        self.assertFalse(log_chain.verify_chain(records, hash_record)["ok"])

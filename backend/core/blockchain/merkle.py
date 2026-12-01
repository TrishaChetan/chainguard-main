"""Deterministic Ethereum-Keccak Merkle tree helpers for audit batches."""

from web3 import Web3


def _digest_bytes(digest: str | bytes) -> bytes:
    if isinstance(digest, bytes):
        value = digest
    elif isinstance(digest, str):
        normalized = digest[2:] if digest.startswith("0x") else digest
        try:
            value = bytes.fromhex(normalized)
        except ValueError as exc:
            raise ValueError("Merkle hashes must be hexadecimal") from exc
    else:
        raise TypeError("Merkle hashes must be hex strings or bytes")
    if len(value) != 32:
        raise ValueError("Merkle hashes must be exactly 32 bytes")
    return value


def _hex(value: bytes) -> str:
    return "0x" + value.hex()


def hash_pair(left: str | bytes, right: str | bytes) -> str:
    """Hash ordered children; sibling order is never sorted."""
    return _hex(Web3.keccak(_digest_bytes(left) + _digest_bytes(right)))


def build_merkle_tree(leaf_hashes: list[str | bytes]) -> dict:
    """Build a tree, duplicating the final node on every odd-width level."""
    if not leaf_hashes:
        raise ValueError("A Merkle tree requires at least one leaf")
    levels = [[_hex(_digest_bytes(item)) for item in leaf_hashes]]
    while len(levels[-1]) > 1:
        current = levels[-1]
        next_level = []
        for index in range(0, len(current), 2):
            left = current[index]
            right = current[index + 1] if index + 1 < len(current) else left
            next_level.append(hash_pair(left, right))
        levels.append(next_level)
    return {"root": levels[-1][0], "levels": levels}


def generate_merkle_proof(leaf_hashes: list[str | bytes], leaf_index: int) -> list[dict[str, str]]:
    """Return leaf-to-root siblings with explicit left/right positions."""
    tree = build_merkle_tree(leaf_hashes)
    if not isinstance(leaf_index, int) or not 0 <= leaf_index < len(leaf_hashes):
        raise IndexError("Merkle leaf index is out of range")
    proof = []
    index = leaf_index
    for level in tree["levels"][:-1]:
        if index % 2:
            sibling_index = index - 1
            position = "left"
        else:
            sibling_index = index + 1 if index + 1 < len(level) else index
            position = "right"
        proof.append({"hash": level[sibling_index], "position": position})
        index //= 2
    return proof


def proof_depth(leaf_count: int) -> int:
    """Number of siblings a valid proof has for a tree of ``leaf_count`` leaves."""
    if type(leaf_count) is not int or leaf_count < 1:
        raise ValueError("leaf_count must be a positive integer")
    depth, width = 0, leaf_count
    while width > 1:
        width = (width + 1) // 2
        depth += 1
    return depth


def root_from_indexed_proof(leaf: str | bytes, leaf_index: int, leaf_count: int,
                            siblings: list[dict]) -> str:
    """Fold a proof into a root, rejecting any proof whose *shape* is wrong.

    Folding siblings blindly accepts proofs that no honest tree produces. This
    strict form binds the proof to one leaf position in one tree size:

    - exactly ``proof_depth(leaf_count)`` siblings, so an internal node can
      never be passed off as a leaf with a shortened proof
    - every ``position`` is the one ``leaf_index`` implies at that level
    - the unpaired last node of an odd-width level may only be paired with
      itself, which is what the builder does

    Because this tree duplicates the last node on odd levels, ``[a, b, c]`` and
    ``[a, b, c, c]`` share a root (the CVE-2012-2459 shape). Binding
    ``leaf_count`` here, and to the ``logCount`` anchored on-chain, is what
    keeps that from becoming an extra, phantom record.
    """
    if type(leaf_index) is not int or type(leaf_count) is not int:
        raise ValueError("leaf_index and leaf_count must be integers")
    if leaf_count < 1 or not 0 <= leaf_index < leaf_count:
        raise ValueError("leaf_index is outside the batch")
    if not isinstance(siblings, list) or len(siblings) != proof_depth(leaf_count):
        raise ValueError(f"a {leaf_count}-leaf batch needs exactly {proof_depth(leaf_count)} sibling(s)")
    current = _hex(_digest_bytes(leaf))
    width, index = leaf_count, leaf_index
    for level, sibling in enumerate(siblings):
        if not isinstance(sibling, dict) or set(sibling) != {"hash", "position"}:
            raise ValueError(f"sibling {level} must be exactly {{hash, position}}")
        expected = "left" if index % 2 else "right"
        if sibling["position"] != expected:
            raise ValueError(f"sibling {level} must be on the {expected} for leaf {leaf_index}")
        value = _hex(_digest_bytes(sibling["hash"]))
        if width % 2 and index == width - 1 and value != current:
            raise ValueError(f"sibling {level} of an unpaired node must be the node itself")
        current = hash_pair(value, current) if expected == "left" else hash_pair(current, value)
        width, index = (width + 1) // 2, index // 2
    return current

"""Hash-chain linkage between consecutive audit records (log completeness).

A Merkle batch proves that a record it contains was not edited. It cannot
prove that nothing was *left out*: an operator could delete a record before it
is batched, or drop a whole batch, and every remaining proof would still
verify.

Each record therefore carries ``metadata.log_chain``::

    {"sequence": n, "previous_hash": keccak(canonical(record n-1))}

The first record links to ``GENESIS_HASH``. Because the link is inside the
record, it is covered by the record's leaf hash and so by the anchored Merkle
root. Removing record *k* means rewriting record *k+1*'s ``previous_hash``,
which changes its leaf hash and breaks *its* anchored proof. Reordering or
renumbering breaks the same way. Truncating the tail is the one change a
chain alone cannot reveal; ``chain_head`` gives auditors a (sequence, hash)
checkpoint to pin and compare later.

Records written before this field existed are reported as ``legacy`` and are
never treated as tampering.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable

GENESIS_HASH = "0x" + "00" * 32
FIELD = "log_chain"


def link_for(previous_records: list[dict[str, Any]], hash_record: Callable[[dict], str]) -> dict[str, Any]:
    """Return the linkage the next appended record must carry."""
    if not previous_records:
        return {"sequence": 0, "previous_hash": GENESIS_HASH}
    return {"sequence": len(previous_records), "previous_hash": hash_record(previous_records[-1])}


def link_of(record: dict[str, Any]) -> dict[str, Any] | None:
    metadata = record.get("metadata")
    if not isinstance(metadata, dict):
        return None
    return metadata.get(FIELD)


def valid_link_shape(link: Any) -> bool:
    if not isinstance(link, dict) or set(link) != {"sequence", "previous_hash"}:
        return False
    sequence, previous = link["sequence"], link["previous_hash"]
    if type(sequence) is not int or sequence < 0 or not isinstance(previous, str):
        return False
    if not previous.startswith("0x") or len(previous) != 66:
        return False
    try:
        bytes.fromhex(previous[2:])
    except ValueError:
        return False
    return previous == previous.lower()


def chain_head(records: list[dict[str, Any]], hash_record: Callable[[dict], str]) -> dict[str, Any]:
    """Checkpoint an auditor can pin: the last sequence number and its hash."""
    if not records:
        return {"length": 0, "head_sequence": None, "head_hash": GENESIS_HASH}
    return {"length": len(records), "head_sequence": len(records) - 1,
            "head_hash": hash_record(records[-1])}


def verify_chain(records: Iterable[dict[str, Any]], hash_record: Callable[[dict], str],
                 *, expected_head: dict[str, Any] | None = None, positional: bool = False) -> dict[str, Any]:
    """Check sequence continuity and hash links across a set of records.

    ``records`` must be the complete log but may arrive in any order (e.g. an
    exported bundle). With
    ``positional=True`` (the complete log file, in storage order) sequences
    must also increase in storage order and the first chained record must sit
    at its own position, so records removed from the very start are caught.
    Findings:

    - ``GAP``: a sequence number is missing, so a record was removed
    - ``BROKEN_LINK``: a record does not commit to the hash of its predecessor
    - ``DUPLICATE_SEQUENCE``: two different records claim the same position
    - ``BAD_GENESIS``: sequence 0 does not link to the genesis hash
    - ``MALFORMED``: the linkage field is present but not well formed
    - ``OUT_OF_ORDER``: (positional) storage order disagrees with sequence order
    - ``TRUNCATED`` / ``HEAD_MISMATCH``: compared with a pinned ``expected_head``
    """
    findings: list[dict[str, Any]] = []
    legacy = 0
    by_sequence: dict[int, list[dict[str, Any]]] = {}
    last_stored: int | None = None
    for position, record in enumerate(records):
        link = link_of(record)
        if link is None:
            legacy += 1
            continue
        if not valid_link_shape(link):
            findings.append({"kind": "MALFORMED", "action_id": record.get("action_id"),
                             "detail": "metadata.log_chain is not a valid {sequence, previous_hash} link"})
            continue
        if positional:
            sequence = link["sequence"]
            if last_stored is None and sequence > position:
                # Nothing before the first chained record may disappear either.
                findings.append({"kind": "GAP", "from_sequence": position, "to_sequence": sequence - 1,
                                 "detail": f"{sequence - position} record(s) missing from the start of the log"})
            elif (last_stored is None and sequence < position) or (last_stored is not None and sequence <= last_stored):
                findings.append({"kind": "OUT_OF_ORDER", "sequence": sequence, "position": position,
                                 "action_id": record.get("action_id"),
                                 "detail": f"record #{sequence} is stored out of sequence order"})
            last_stored = sequence
        by_sequence.setdefault(link["sequence"], []).append(record)

    hashes: dict[int, str] = {}
    for sequence, group in by_sequence.items():
        distinct = {hash_record(r) for r in group}
        if len(distinct) > 1:
            findings.append({"kind": "DUPLICATE_SEQUENCE", "sequence": sequence,
                             "action_ids": sorted(str(r.get("action_id")) for r in group),
                             "detail": "different records claim the same position in the log"})
        hashes[sequence] = hash_record(group[0])

    sequences = sorted(by_sequence)
    if sequences:
        first, last = sequences[0], sequences[-1]
        if not positional and first > legacy:
            # In a complete log, legacy (pre-chain) records occupy positions
            # 0..legacy-1, so chaining must start right after them. A later
            # start means records were removed from the front of the log,
            # where no surviving predecessor link can reveal it.
            first = legacy
        missing = sorted(set(range(first, last + 1)) - set(sequences))
        for start, end in _ranges(missing):
            findings.append({"kind": "GAP", "from_sequence": start, "to_sequence": end,
                             "detail": f"{end - start + 1} record(s) missing from the log"})
        for sequence in sequences:
            record = by_sequence[sequence][0]
            previous = link_of(record)["previous_hash"]
            if sequence == 0:
                if previous != GENESIS_HASH:
                    findings.append({"kind": "BAD_GENESIS", "sequence": 0,
                                     "action_id": record.get("action_id"),
                                     "detail": "first record does not link to the genesis hash"})
            elif sequence - 1 in hashes and hashes[sequence - 1] != previous:
                findings.append({"kind": "BROKEN_LINK", "sequence": sequence,
                                 "action_id": record.get("action_id"),
                                 "detail": f"previous_hash does not match record #{sequence - 1}"})

    if expected_head and expected_head.get("head_sequence") is not None:
        pinned = expected_head["head_sequence"]
        if not sequences or sequences[-1] < pinned:
            findings.append({"kind": "TRUNCATED", "sequence": pinned,
                             "detail": f"log ends before pinned head #{pinned}"})
        elif hashes.get(pinned) != str(expected_head.get("head_hash", "")).lower():
            findings.append({"kind": "HEAD_MISMATCH", "sequence": pinned,
                             "detail": f"record #{pinned} differs from the pinned head"})

    return {
        "ok": not findings,
        "chained_records": sum(len(g) for g in by_sequence.values()),
        "legacy_records": legacy,
        "first_sequence": sequences[0] if sequences else None,
        "last_sequence": sequences[-1] if sequences else None,
        "complete_from_genesis": bool(sequences) and sequences[0] == 0 and not findings,
        "findings": findings,
    }


def _ranges(values: list[int]):
    if not values:
        return
    start = previous = values[0]
    for value in values[1:]:
        if value != previous + 1:
            yield start, previous
            start = value
        previous = value
    yield start, previous

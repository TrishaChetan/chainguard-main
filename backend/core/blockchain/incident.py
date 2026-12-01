"""Incident mode: read and toggle AgentTrustRegistry's emergency pause.

While the registry is paused, no new agents, credentials or delegations can be
anchored, and the governance pipeline BLOCKs every live action. Revocation and
audit anchoring keep working so responders can contain and document the
incident.

Registries deployed before incident mode existed have no ``paused()``
function; they report ``supported: False`` and are never treated as paused.
Any *other* failure to read the flag propagates, so callers fail closed.

    python -m backend.core.blockchain.incident status
    python -m backend.core.blockchain.incident pause "Agent_A key suspected compromised"
    python -m backend.core.blockchain.incident unpause
"""

from __future__ import annotations

import json
import sys

from web3 import Web3

PAUSE_OPERATION = "incident_pause"
UNPAUSE_OPERATION = "incident_unpause"
_PAUSED_SELECTOR = bytes(Web3.keccak(text="paused()")[:4])


def supported(web3, contract) -> bool:
    """True if the deployed bytecode dispatches ``paused()``."""
    code = bytes(web3.eth.get_code(contract.address))
    return _PAUSED_SELECTOR in code


def status(web3, contract) -> dict:
    if not supported(web3, contract):
        return {"supported": False, "paused": False, "paused_at": None,
                "contract_address": contract.address}
    paused = bool(contract.functions.paused().call())
    paused_at = int(contract.functions.pausedAt().call()) if paused else None
    return {"supported": True, "paused": paused, "paused_at": paused_at,
            "contract_address": contract.address}


def current_status() -> dict:
    from . import chain
    web3, contract, _, _ = chain.contract_context()
    return status(web3, contract)


def _transact(build) -> dict:
    from . import chain
    web3, contract, root, _ = chain.contract_context()
    if not supported(web3, contract):
        raise RuntimeError("INCIDENT_MODE_UNSUPPORTED: redeploy the registry to enable incident mode")
    tx_hash = chain.submit_transaction(web3, build(contract), root)
    receipt = web3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
    if receipt.status != 1:
        raise RuntimeError("INCIDENT_MODE_TRANSACTION_FAILED")
    return {**status(web3, contract), "transaction_hash": Web3.to_hex(tx_hash),
            "block_number": receipt.blockNumber}


def pause(reason: str) -> dict:
    if not isinstance(reason, str) or not reason.strip() or len(reason.encode("utf-8")) > 280:
        raise ValueError("Incident reason must be 1-280 bytes")
    return _transact(lambda contract: contract.functions.pause(reason))


def unpause() -> dict:
    return _transact(lambda contract: contract.functions.unpause())


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Inspect or toggle registry incident mode.")
    parser.add_argument("command", choices=["status", "pause", "unpause"])
    parser.add_argument("reason", nargs="?")
    args = parser.parse_args(argv)
    from backend.core.governance.pipeline import canonical_context
    try:
        with canonical_context():
            if args.command == "status":
                result = current_status()
            elif args.command == "pause":
                if not args.reason:
                    parser.error("pause needs a reason")
                result = pause(args.reason)
            else:
                result = unpause()
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""An isolated, disposable ChainGuard deployment for one swarm run.

A fresh AgentTrustRegistry and GrantAuthority on the local Hardhat chain,
private state files, its own audit log, batches and circuit breaker, and the
role-baselined drift model. The process's existing policy state is restored
afterwards, so a swarm never touches the demo or saved evidence.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from backend.core.authorization import agents as a
from backend.core.authorization.logger import ACTION_LOG
from backend.core.blockchain import chain, grant_authority, integration
from backend.core.blockchain.audit_log import AuditLogStore
from backend.core.blockchain.batch_manager import BatchManager
from backend.core.governance import pipeline
from backend.core.governance.circuit_breaker import CircuitBreaker
from backend.core.revocation import revocation

from .drift import swarm_detector


@dataclass
class Environment:
    folder: Path
    web3: object
    registry: object
    root: str
    store: AuditLogStore
    batches: BatchManager
    breaker: CircuitBreaker

    def register_on_chain(self, agent_id: str, address: str) -> None:
        receipt = self.web3.eth.wait_for_transaction_receipt(chain.submit_transaction(
            self.web3, self.registry.functions.registerAgent(integration.agent_hash(agent_id), address), self.root),
            timeout=120)
        if receipt.status != 1:
            raise RuntimeError(f"REGISTRATION_FAILED: {agent_id}")

    def chain_time(self) -> int:
        return int(self.web3.eth.get_block("latest").timestamp)


@contextmanager
def swarm_environment(folder: Path, *, batch_size: int = 10, detector_seed: int = 11):
    if chain.NETWORK_PROFILE != "hardhat" or chain.connect().eth.chain_id != 31337:
        raise RuntimeError("SWARM_REQUIRES_LOCAL_HARDHAT: start `npm run node` in blockchain/ first")
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    saved = deepcopy((a.AGENTS, a.ROOT_AUTHORITY_RECORD, a.DELEGATION_LEDGER, ACTION_LOG))
    saved_verifier = a._policy_verifier
    a.AGENTS.clear(); a.ROOT_AUTHORITY_RECORD.clear(); a.DELEGATION_LEDGER.clear(); ACTION_LOG.clear()
    a._policy_verifier = None
    try:
        with ExitStack() as stack:
            for name, filename in (("STATE_PATH", "ethereum_state.json"), ("DEPLOYMENT_PATH", "deployment.json"),
                                   ("CREDENTIALS_PATH", "credentials.json")):
                stack.enter_context(patch.object(chain, name, folder / filename))
                stack.enter_context(patch.object(revocation, "BUNDLE_" + name, folder / filename))
            chain.deploy_registry()
            web3, registry, root, _ = chain.contract_context()
            store = AuditLogStore(folder / "audit_logs.jsonl")
            batches = BatchManager(store, folder / "batches.json", batch_size=batch_size)
            breaker = CircuitBreaker(folder / "circuit_breaker.json")
            for name, value in (("DATA_DIR", folder), ("AUDIT_LOG_STORE", store),
                                ("AUDIT_BATCH_MANAGER", batches), ("CIRCUIT_BREAKER", breaker)):
                stack.enter_context(patch.object(pipeline, name, value))
            stack.enter_context(patch.dict(pipeline._runtime, {"module1_ready": True,
                                                               "model": swarm_detector(detector_seed)}))
            environment = Environment(folder, web3, registry, root, store, batches, breaker)
            # ROOT's registry identity is what every root signature is checked against.
            environment.register_on_chain(a.ROOT_AUTHORIZER, root)
            grant_authority.deploy_local()
            yield environment
    finally:
        a.AGENTS.clear(); a.AGENTS.update(saved[0])
        a.ROOT_AUTHORITY_RECORD[:] = saved[1]; a.DELEGATION_LEDGER[:] = saved[2]; ACTION_LOG[:] = saved[3]
        a._policy_verifier = saved_verifier

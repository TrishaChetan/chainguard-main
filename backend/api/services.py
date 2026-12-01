"""Read existing module evidence and delegate decisions to Module 6."""

import json
from pathlib import Path
from threading import RLock

import joblib
from web3 import Web3

from backend.core.governance import pipeline
from backend.core.authorization import agents as module1_agents
from backend.core.blockchain.diagnostics import public_response
from backend.core.blockchain import chain, integration
from backend.core.blockchain.anchor import get_proof, verify_proof
from backend.core.blockchain.audit_log import hash_record
from backend.core.blockchain import log_chain
from backend.core.blockchain.batch_manager import batch_key
from backend.core.blockchain.batch_verifier import verify_anchored_proof, verify_proof as verify_merkle_proof
from backend.core.tracing.tracer import trace_action, trace_agent_authority
from backend.core.revocation.revocation import get_revocation_status
from backend.core.governance.main import load_scenarios
from backend.core.governance.runtime_evidence import build_persisted_report, scenario_category, source_action, saved_verdict
from backend.core.tracing.tracer import trace_audit_record
from backend.core.governance.pipeline import DATA_DIR, MODEL_PATH, canonical_context, prepare_runtime, run_governance_pipeline

from .schemas import ActionInput
from backend.core.blockchain.evidence import EvidenceError, read_object, validate_deployment, validate_provenance, validate_credential_metadata, validate_model_metrics

ROOT = Path(__file__).resolve().parents[2]
REPORT_PATH = DATA_DIR / "final_report.json"
LOCK = RLock()  # Module 6's canonical_context temporarily patches module paths.
SCENARIOS = {
    "normal": "NORMAL",
    "self_escalation": "SELF_ESCALATION",
    "unauthorized_delegation": "UNAUTHORIZED_DELEGATION",
    "post_decommission": "POST_DECOMMISSION_ACTIVITY",
    "scope_creep": "SCOPE_CREEP",
}


def _validate_report(report):
    try:
        modules = report["modules"]
        if any(not isinstance(modules[key], dict) for key in ("module2_blockchain", "module3_tracing", "module4_anomaly", "module5_revocation")):
            raise ValueError()
        validate_model_metrics(modules["module4_anomaly"])
        blockchain = modules["module2_blockchain"]
        for key in ("registered_identities", "credentials_issued", "delegations_anchored", "revocations_anchored", "action_hashes_anchored"):
            if type(blockchain[key]) is not int or blockchain[key] < 0:
                raise ValueError()
        latency = report["end_to_end_latency"]
        for key in ("total_average_ms", "total_worst_case_ms", "pipeline_bottleneck_step"):
            latency[key]
        if type(report["scenario_counts"]["total"]) is not int or not isinstance(report["scenarios"], list):
            raise ValueError()
        if report["scenario_counts"]["total"] != len(report["scenarios"]):
            raise ValueError()
        for row in report["scenarios"]:
            for key in ("scenario", "actor", "expected_class", "record_id"):
                if not isinstance(row[key], str):
                    raise ValueError()
            for key in ("authorized", "drift_applicable", "drift_flagged", "revoked", "chain_verified"):
                if type(row[key]) is not bool:
                    raise ValueError()
            if row["final_decision"] not in ("ALLOW", "BLOCK", "REVIEW") or not isinstance(row["detected_by"], list):
                raise ValueError()
            for key in ("drift_score", "resolution_time_ms"):
                if row[key] is not None and type(row[key]) not in (int, float):
                    raise ValueError()
        report["end_to_end_attack_coverage"]
    except (KeyError, TypeError, ValueError):
        raise EvidenceError("EVIDENCE_CORRUPT") from None


def _deployment_path() -> Path:
    # The local API uses the canonical governance registry. The Sepolia
    # deployment is recorded in blockchain's network-specific state directory.
    return chain.DEPLOYMENT_PATH if chain.NETWORK_PROFILE == "sepolia" else DATA_DIR / "deployment.json"


@public_response
def final_report() -> dict:
    if chain.NETWORK_PROFILE == "sepolia":
        with LOCK:
            return build_persisted_report(DATA_DIR, pipeline.AUDIT_BATCH_MANAGER)
    report = read_object(REPORT_PATH)
    if "blockchain_deployment" in report:
        # Legacy reports are historical, but must belong to this profile.
        validate_deployment(report["blockchain_deployment"], chain.NETWORK_PROFILE)
    _validate_report(report)
    return report


@public_response
def health() -> dict:
    deployment_path = _deployment_path()
    deployment = read_object(deployment_path, optional=True)
    if deployment:
        validate_deployment(deployment, chain.NETWORK_PROFILE)
    rpc_connected = contract_available = False
    live_chain_id = None
    latest_block = None
    error = None
    try:
        with LOCK, canonical_context():
            web3 = chain.connect(deployment.get("rpc_url") or None)
            if web3.eth.chain_id != chain.EXPECTED_CHAIN_IDS[chain.NETWORK_PROFILE]:
                raise EvidenceError("NETWORK_MISMATCH", 409)
            rpc_connected = True
            live_chain_id = web3.eth.chain_id
            latest_block = web3.eth.block_number
            contract_address = deployment.get("contract_address")
            contract_available = bool(
                contract_address
                and live_chain_id == deployment.get("chain_id")
                and web3.eth.get_code(contract_address)
            )
    except EvidenceError:
        raise
    except Exception as exc:
        # Provider exceptions may include credential-bearing RPC URLs; expose
        # only a short diagnostic category to the browser.
        error = "RPC_OFFLINE" if not rpc_connected else "CONTRACT_NOT_DEPLOYED_ON_CURRENT_NETWORK"
    chain_id = live_chain_id or deployment.get("chain_id") or chain.EXPECTED_CHAIN_IDS.get(chain.NETWORK_PROFILE)
    explorer_base = _audit_explorer_base(chain_id or 0)
    contract_address = deployment.get("contract_address")
    return {
        "api_online": True,
        "rpc_connected": rpc_connected,
        "chain_id": chain_id,
        "network_name": _network_name(chain_id),
        "contract_available": contract_available,
        "contract_address": contract_address,
        "latest_block": latest_block,
        "explorer_available": explorer_base is not None,
        "explorer": {
            "base_url": explorer_base,
            "contract_url": f"{explorer_base}/address/{contract_address}" if explorer_base and contract_address else None,
        } if explorer_base else None,
        "ml_model_available": MODEL_PATH.is_file(),
        "status": "ONLINE" if rpc_connected and contract_available and MODEL_PATH.is_file() else "DEGRADED",
        "error": error or (None if contract_available else "CONTRACT_NOT_DEPLOYED_ON_CURRENT_NETWORK"),
    }


@public_response
def overview() -> dict:
    report = final_report()
    _validate_report(report)
    blockchain = report["modules"]["module2_blockchain"]
    latency = report["end_to_end_latency"]
    return {
        "registered_agents": blockchain["registered_identities"] - 1,
        "registered_identities": blockchain["registered_identities"],
        "credentials": blockchain["credentials_issued"],
        "delegations": blockchain["delegations_anchored"],
        "revocations": blockchain["revocations_anchored"],
        "anchored_actions": blockchain["action_hashes_anchored"] + blockchain.get("anchored_audit_records", 0),
        "attack_coverage": report["end_to_end_attack_coverage"],
        "average_pipeline_latency_ms": latency["total_average_ms"],
        "worst_pipeline_latency_ms": latency["total_worst_case_ms"],
        "bottleneck_step": latency["pipeline_bottleneck_step"],
        "scenario_count": report["scenario_counts"]["total"],
    }


@public_response
def agents() -> list[dict]:
    with LOCK:
        prepare_runtime()
        with canonical_context():
            _, contract, _, _ = chain.contract_context()
            addresses = {
                agent_id: contract.functions.agentAddresses(integration.agent_hash(agent_id)).call()
                for agent_id in module1_agents.AGENTS
            }
        return [
            {
                "agent_id": agent.agent_id,
                "role": agent.role,
                "status": agent.status,
                "direct_permissions": list(agent.direct_permissions),
                "delegated_permissions": list(agent.delegated_permissions),
                "effective_permissions": list(agent.effective_permissions),
                "revoked_permissions": list(agent.revoked_permissions),
                "blockchain_address": addresses[agent.agent_id],
            }
            for agent in module1_agents.AGENTS.values()
        ]


@public_response
def agent_credentials(agent_id: str) -> dict:
    """Readable credential metadata; Module 3 supplies the historical proof result."""
    with LOCK, canonical_context():
        state = chain.load_state()
        web3, contract, _, _ = chain.contract_context()
        address = contract.functions.agentAddresses(integration.agent_hash(agent_id)).call()
        if address == "0x" + "0" * 40:
            raise LookupError(f"Unknown agent: {agent_id}")
        identities = {
            contract.functions.agentAddresses(integration.agent_hash(name)).call(): name
            for name in ("ROOT_AUTHORIZER", "Agent_A", "Agent_B", "Agent_C", "Agent_D")
        }
        credentials = []
        for credential in state["credentials"].values():
            validate_credential_metadata(credential)
            if credential["agent_id"] != agent_id:
                continue
            permission = credential["allowed_permission_scope"][0]
            trace = trace_agent_authority(agent_id, permission)
            credentials.append({
                "credential_id": credential["credential_id"],
                "permission": permission,
                "issuer": identities.get(credential["issuer"], credential["issuer"]),
                "issuer_address": credential["issuer"],
                "allowed_permission_scope": credential["allowed_permission_scope"],
                "delegation_scope": credential["delegation_scope"],
                "issued_at": credential["issued_at"],
                "expires_at": credential["expires_at"],
                "status": credential["current_status"],
                "content_hash": credential["content_hash"],
                "transaction_hash": credential["transaction_hash"],
                "block_number": web3.eth.get_transaction_receipt(credential["transaction_hash"]).blockNumber,
                "proof_status": "PASS" if trace["valid"] else "FAIL",
                "proof_basis": "ROOT_CREDENTIAL" if identities.get(credential["issuer"]) == "ROOT_AUTHORIZER" else "AUTHORITY_CHAIN",
                "trace_verdict": trace["verdict"],
            })
        return {"agent_id": agent_id, "credentials": credentials}


@public_response
def trace_authority(agent_id: str, permission: str) -> dict:
    with LOCK, canonical_context():
        return trace_agent_authority(agent_id, permission)


@public_response
def trace_scenario_action(name: str) -> dict:
    if chain.NETWORK_PROFILE == "sepolia":
        with LOCK, canonical_context():
            record = _saved_audit_scenario(name)
            proof = pipeline.AUDIT_BATCH_MANAGER.generate_proof(record["action_id"])
            result = trace_audit_record(record, proof)
            result["governance_decision"] = record["governance_verdict"]
            result["saved_trace_verdict"] = record["trace_verdict"]
            return result
    action = scenario_action(name)
    with LOCK, canonical_context():
        return trace_action(action)


@public_response
def delegation_graph() -> dict:
    with LOCK:
        prepare_runtime()
    with LOCK, canonical_context():
        state = chain.load_state()
        _, contract, _, deployment = chain.contract_context()
        identities = ("ROOT_AUTHORIZER", "Agent_A", "Agent_B", "Agent_C", "Agent_D")
        nodes = [
            {
                "id": name,
                "type": "agentNode",
                "position": {"x": 100 + (index % 3) * 280, "y": 70 + (index // 3) * 230},
                "data": {
                    "label": name,
                    "role": "Trust Root" if index == 0 else module1_agents.AGENTS[name].role,
                    "address": contract.functions.agentAddresses(integration.agent_hash(name)).call(),
                    "status": "DECOMMISSIONED" if index != 0 and contract.functions.agentRevoked(
                        integration.agent_hash(name)).call() else "ACTIVE",
                },
            }
            for index, name in enumerate(identities)
        ]
        edges = []
        root_address = contract.functions.rootAuthorizer().call()
        for credential in state["credentials"].values():
            validate_credential_metadata(credential)
            if credential["issuer"] != root_address:
                continue
            agent_id = credential["agent_id"]
            permission = credential["allowed_permission_scope"][0]
            trace = trace_agent_authority(agent_id, permission)
            root_hop = next((hop for hop in trace["chain"]
                             if hop["evidence_type"] == "ROOT_CREDENTIAL" and hop["to"] == agent_id), None)
            verified = bool(root_hop and root_hop["proof_verified"])
            edges.append({
                "id": credential["credential_id"], "source": "ROOT_AUTHORIZER", "target": agent_id,
                "from": "ROOT_AUTHORIZER", "to": agent_id, "permission": permission,
                "evidence_type": "ROOT_CREDENTIAL", "anchored": verified,
                "proof_status": "PASS" if verified else "FAIL",
                "transaction_hash": credential.get("transaction_hash"),
                "block_number": root_hop["block_number"] if root_hop else None,
                "content_hash": credential.get("content_hash"),
                "authority_source": "ROOT_AUTHORIZER",
                "credential_status": credential.get("current_status"),
                "data": {"permission": permission, "evidence_type": "ROOT_CREDENTIAL", "proof_status": "PASS" if verified else "FAIL"},
            })
        for record_id, entry in state["records"].items():
            if not isinstance(entry, dict) or not isinstance(entry.get("kind"), str):
                raise EvidenceError("EVIDENCE_CORRUPT")
            if entry["kind"] != "delegation":
                continue
            source = entry.get("source")
            if not isinstance(source, dict) or any(not isinstance(source.get(key), str) for key in ("delegator", "delegatee", "permission", "authority_source", "status")):
                raise EvidenceError("EVIDENCE_CORRUPT")
            try:
                proof = get_proof(record_id)
            except LookupError:
                raise EvidenceError("PROOF_UNAVAILABLE") from None
            validate_provenance(proof, deployment)
            verified = verify_proof(source, proof)
            edges.append({
                "id": record_id, "source": source["delegator"], "target": source["delegatee"],
                "from": source["delegator"], "to": source["delegatee"],
                "permission": source["permission"], "evidence_type": "DELEGATION",
                "anchored": verified, "proof_status": "PASS" if verified else "FAIL",
                "transaction_hash": proof["transaction_hash"],
                "block_number": proof["block_number"],
                "content_hash": proof["content_hash"],
                "authority_source": source["authority_source"],
                "delegation_status": source["status"],
                "data": {"permission": source["permission"], "evidence_type": "DELEGATION", "proof_status": "PASS" if verified else "FAIL"},
            })
        return {"nodes": nodes, "edges": edges, "contract_address": contract.address}


@public_response
def metrics() -> dict:
    report = final_report()
    _validate_report(report)
    return {
        "module2": report["modules"]["module2_blockchain"],
        "module3": report["modules"]["module3_tracing"],
        "module4": report["modules"]["module4_anomaly"],
        "module5": report["modules"]["module5_revocation"],
        "module6": {
            "attack_coverage": report["end_to_end_attack_coverage"],
            "scenario_counts": report["scenario_counts"],
            "latency": report["end_to_end_latency"],
        },
    }


@public_response
def revocation(agent_id: str) -> dict:
    with LOCK, canonical_context():
        return get_revocation_status(agent_id)


def _swarm_dir():
    from backend.core.swarm.__main__ import REPORT_DIR
    return REPORT_DIR


def swarm_runs() -> dict:
    """Saved swarm run reports, newest first (read-only)."""
    runs = []
    for path in sorted(_swarm_dir().glob("run-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        runs.append({"run_id": report.get("run_id", "")[:12], "finished_at": report.get("finished_at"),
                     "brain": report.get("brain", {}).get("kind"), "model": report.get("brain", {}).get("model"),
                     "agents": report.get("stats", {}).get("agents"), "stop_reason": report.get("stop_reason")})
    return {"runs": runs}


def swarm_run(run_id: str | None = None) -> dict:
    import re
    if run_id is None:
        path = _swarm_dir() / "latest.json"
    elif re.fullmatch(r"[0-9a-f]{12}", run_id):
        path = _swarm_dir() / f"run-{run_id}.json"
    else:
        raise LookupError("Unknown swarm run")
    if not path.is_file():
        raise LookupError("No swarm run yet: python -m backend.core.swarm run")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise EvidenceError("SWARM_REPORT_CORRUPT") from None
    report.pop("drift_trace", None)
    return report


@public_response
def incident_status() -> dict:
    from backend.core.blockchain import incident
    with LOCK, canonical_context():
        return incident.current_status()


@public_response
def incident_toggle(enable: bool, authentication=None, reason: str = "") -> dict:
    """Pause/unpause the registry. Requires a ROOT_AUTHORIZER-signed request."""
    from backend.core.authorization.authentication import authenticate
    from backend.core.blockchain import incident
    operation = incident.PAUSE_OPERATION if enable else incident.UNPAUSE_OPERATION
    payload = {"reason": reason} if enable else {}
    with LOCK, canonical_context():
        authenticate(authentication, operation, payload, "ROOT_AUTHORIZER")
        return incident.pause(reason) if enable else incident.unpause()


@public_response
def quarantine_status(agent_id: str) -> dict:
    return pipeline.CIRCUIT_BREAKER.status(agent_id)


@public_response
def quarantined_agents() -> dict:
    agents = pipeline.CIRCUIT_BREAKER.quarantined()
    return {"count": len(agents), "agents": agents}


@public_response
def release_quarantine(agent_id: str, authentication=None, reason: str = "") -> dict:
    with LOCK, canonical_context():
        return pipeline.CIRCUIT_BREAKER.release(agent_id, authentication=authentication, reason=reason)


@public_response
def evaluate(action: ActionInput | dict, authentication=None) -> dict:
    payload = (action if isinstance(action, ActionInput) else ActionInput.model_validate(action)).as_injected_action()
    with LOCK:
        return run_governance_pipeline(payload, authentication=authentication).to_dict()


def scenario_action(name: str) -> dict:
    if chain.NETWORK_PROFILE == "sepolia":
        return source_action(_saved_audit_scenario(name))
    code = SCENARIOS[name]
    matches = [action for category, _, action in load_scenarios() if category == code]
    if not matches:
        raise LookupError(f"No saved {name} scenario")
    return matches[0]


def _saved_audit_scenario(name: str) -> dict:
    for record in pipeline.AUDIT_BATCH_MANAGER.audit_store.list_records():
        if scenario_category(record)[0] == SCENARIOS[name]:
            return record
    raise EvidenceError("EVIDENCE_NOT_FOUND", 404)


@public_response
def run_scenario(name: str) -> dict:
    # Public demo endpoints only replay authenticated stored evidence. Local
    # fresh evaluations require the same signed boundary as every other caller.
    if chain.NETWORK_PROFILE == "sepolia" or pipeline.AUDIT_LOG_STORE.count():
        with LOCK, canonical_context():
            record = _saved_audit_scenario(name)
            proof = pipeline.AUDIT_BATCH_MANAGER.generate_proof(record["action_id"])
            trace = trace_audit_record(record, proof)
            if not trace["action_proof_verified"]:
                raise EvidenceError("PROOF_UNAVAILABLE", 503)
            verdict = saved_verdict(record)
            verdict["trace_result"] = trace
            # This reference comes from the Merkle proof just verified above.
            # Fresh synthetic actions have no individual action transaction.
            verdict["audit_anchor_reference"] = {
                "transaction_hash": proof["blockchain"]["transaction_hash"],
                "block_number": proof["blockchain"]["block_number"],
                "record_id": record["action_id"],
            }
            verdict["audit_batch_status"] = pipeline.AUDIT_BATCH_MANAGER.record_status(record["action_id"])
            return {"scenario": name, "source": "persisted_audit_record", "verdict": verdict}
    raise EvidenceError("SAVED_SCENARIO_UNAVAILABLE", 404)


@public_response
def stage_events(verdict: dict) -> list[dict]:
    """Replay measured stages immediately; the frontend controls visual pacing."""
    timings = verdict["step_latencies"]
    hops = (verdict.get("trace_result") or {}).get("chain") or []
    reference = verdict.get("audit_anchor_reference")
    if reference is None and hops:
        hop = hops[-1]
        reference = {"transaction_hash": hop.get("transaction_hash"), "block_number": hop.get("block_number"), "record_id": hop.get("record_id")}
    elif reference is None and (verdict.get("revocation_status") or {}).get("is_revoked"):
        proof = verdict["revocation_status"].get("chain_proof") or {}
        reference = {"transaction_hash": proof.get("transaction_hash"), "block_number": proof.get("block_number"), "record_id": proof.get("record_id")}
    elif reference is None and not str(verdict["action"].get("record_id", "")).startswith("synthetic:"):
        try:
            with LOCK, canonical_context():
                proof = get_proof(integration.blockchain_record_id("action", verdict["action"]))
            reference = {"transaction_hash": proof["transaction_hash"], "block_number": proof["block_number"], "record_id": proof["record_id"]}
        except (KeyError, RuntimeError, ValueError):
            pass
    stages = (
        ("AUTHORIZATION", "authorization_ms", {"authorized": verdict["authorized"]}),
        ("TRACE", "trace_context_ms", {"trace_verdict": verdict["trace_context_verdict"], "chain_depth": len(hops) if hops else None}),
        ("DRIFT_SCORING", "drift_scoring_ms", {"drift_score": verdict["drift_score"], "drift_flagged": verdict["drift_flagged"], "applicable": verdict["drift_applicable"]}),
        ("REVOCATION_CHECK", "revocation_check_ms", {"revoked": bool(verdict["revocation_status"] and verdict["revocation_status"]["is_revoked"]), "proof_available": bool(verdict["revocation_status"] and verdict["revocation_status"].get("proof_verified"))}),
        ("BLOCKCHAIN_VERIFY", "chain_verification_ms", {"proof_status": verdict["chain_check_status"], "chain_verified": verdict["chain_verified"], "reference": reference}),
    )
    events = []
    for name, latency_key, detail in stages:
        events.append({"event": f"{name}_STARTED", "status": "RUNNING", "replay": True})
        events.append({"event": f"{name}_COMPLETE", "status": "COMPLETE", "latency_ms": timings[latency_key], "replay": True, **detail})
    events.append({"event": "VERDICT_COMPLETE", "status": verdict["governance_decision"], "decision": verdict["governance_decision"], "total_latency_ms": verdict["total_latency_ms"], "replay": True, "verdict": verdict})
    return events


def _network_name(chain_id: int | None) -> str:
    if chain_id == 31337:
        return "Hardhat Local"
    if chain_id == 11155111:
        return "Ethereum Sepolia"
    if chain_id is None:
        return "Sepolia" if chain.NETWORK_PROFILE == "sepolia" else "Hardhat Local"
    return f"EVM Chain {chain_id}"


def _audit_explorer_base(chain_id: int) -> str | None:
    return "https://sepolia.etherscan.io" if chain_id == 11155111 else None


@public_response
def audit_status() -> dict:
    manager = pipeline.AUDIT_BATCH_MANAGER
    with manager.snapshot() as (_, state):
        pending = manager.pending_summary()
        batches = state["batches"]
    deployment_path = _deployment_path()
    deployment = read_object(deployment_path, optional=True)
    chain_id = deployment.get("chain_id") or chain.EXPECTED_CHAIN_IDS.get(chain.NETWORK_PROFILE)
    if deployment:
        validate_deployment(deployment, chain.NETWORK_PROFILE)
    for batch in batches:
        if batch["status"] == "ANCHORED":
            validate_provenance(batch, deployment, prefix="blockchain_")
    rpc_connected = contract_available = False
    current_block = latest_block = contract_address = None
    try:
        with LOCK, canonical_context():
            web3 = chain.connect(deployment.get("rpc_url") or None)
            if web3.eth.chain_id != chain.EXPECTED_CHAIN_IDS[chain.NETWORK_PROFILE]:
                raise EvidenceError("NETWORK_MISMATCH", 409)
            rpc_connected = True
            current_block = latest_block = web3.eth.block_number
            chain_id = web3.eth.chain_id
            contract_address = deployment.get("contract_address")
            contract_available = bool(
                contract_address
                and chain_id == deployment.get("chain_id")
                and web3.eth.get_code(contract_address)
            )
    except EvidenceError:
        raise
    except Exception:
        pass
    explorer_base = _audit_explorer_base(chain_id or 0)
    return {
        **pending,
        "batch_size": manager.batch_size,
        "batch_max_age_seconds": manager.max_age_seconds,
        "anchored_batch_count": sum(batch["status"] == "ANCHORED" for batch in batches),
        "network": _network_name(chain_id),
        "network_name": _network_name(chain_id),
        "chain_id": chain_id,
        "rpc_connected": rpc_connected,
        "contract_available": contract_available,
        "contract_address": contract_address or deployment.get("contract_address"),
        "current_block": current_block,
        "latest_block": latest_block,
        "explorer_available": explorer_base is not None,
        "explorer_url": explorer_base,
        "explorer": {
            "base_url": explorer_base,
            "contract_url": f"{explorer_base}/address/{contract_address}" if explorer_base and contract_address else None,
        } if explorer_base else None,
        "deployment_contract_address": deployment.get("contract_address"),
        "connection_status": (
            "RPC_OFFLINE" if not rpc_connected else
            "CONTRACT_NOT_DEPLOYED_ON_CURRENT_NETWORK" if not contract_available else "CONNECTED"
        ),
    }


@public_response
def audit_logs(limit: int = 100, offset: int = 0) -> dict:
    manager = pipeline.AUDIT_BATCH_MANAGER
    # Put the newest action first so the default page always surfaces recent
    # governed activity even when the append-only log grows beyond its limit.
    with manager.snapshot() as (snapshot_records, _):
        records = list(reversed(snapshot_records))
        selected = records[offset:offset + limit]
        return {
            "total": len(records),
            "limit": limit,
            "offset": offset,
            "records": [
                {**record, "batch_status": manager.record_status(record["action_id"])}
                for record in selected
            ],
        }


@public_response
def audit_chain() -> dict:
    """Log-completeness view: pinned head checkpoint plus hash-chain continuity."""
    manager = pipeline.AUDIT_BATCH_MANAGER
    with manager.snapshot() as (records, _):
        head = log_chain.chain_head(records, hash_record)
        continuity = log_chain.verify_chain(records, hash_record, positional=True)
    return {"head": head, **continuity}


@public_response
def audit_batches(limit: int = 100, offset: int = 0) -> dict:
    deployment_path = _deployment_path()
    deployment = read_object(deployment_path, optional=True)
    if deployment:
        validate_deployment(deployment, chain.NETWORK_PROFILE)
    chain_id = deployment.get("chain_id") or chain.EXPECTED_CHAIN_IDS.get(chain.NETWORK_PROFILE)
    with LOCK, canonical_context():
        try:
            web3 = chain.connect(deployment.get("rpc_url") or None)
            if web3.eth.chain_id != chain.EXPECTED_CHAIN_IDS[chain.NETWORK_PROFILE]:
                raise EvidenceError("NETWORK_MISMATCH", 409)
            chain_id = web3.eth.chain_id
        except EvidenceError:
            raise
        except Exception:
            pass
    all_batches = pipeline.AUDIT_BATCH_MANAGER.list_batches()
    for batch in all_batches:
        if batch["status"] == "ANCHORED":
            validate_provenance(batch, deployment, prefix="blockchain_")
    selected = all_batches[offset:offset + limit]
    explorer = _audit_explorer_base(chain_id or 0)
    return {
        "total": len(all_batches),
        "limit": limit,
        "offset": offset,
        "batches": [
            {
                **batch,
                "explorer_transaction_url": f"{explorer}/tx/{batch['blockchain_tx_hash']}"
                if explorer and batch.get("blockchain_tx_hash") else None,
                "explorer_block_url": f"{explorer}/block/{batch['blockchain_block_number']}"
                if explorer and batch.get("blockchain_block_number") is not None else None,
                "explorer_contract_url": f"{explorer}/address/{batch['blockchain_contract_address']}"
                if explorer and batch.get("blockchain_contract_address") else None,
            }
            for batch in selected
        ],
    }


@public_response
def audit_batch(batch_id: str) -> dict:
    batch = pipeline.AUDIT_BATCH_MANAGER.get_batch(batch_id)
    if batch is None:
        raise LookupError(f"Unknown audit batch: {batch_id}")
    if batch["status"] == "ANCHORED":
        validate_provenance(batch, read_object(_deployment_path()), prefix="blockchain_")
        with LOCK, canonical_context():
            proof_status = "VERIFIED" if pipeline.AUDIT_BATCH_MANAGER.verify_anchored_record_proof(
                batch["first_action_id"]
            ) else "VERIFY FAILED"
    elif batch.get("anchor_error"):
        proof_status = "ANCHOR FAILED"
    else:
        proof_status = "PENDING"
    explorer = _audit_explorer_base(batch.get("blockchain_chain_id") or 0)
    return {
        **batch,
        "proof_status": proof_status,
        "explorer_transaction_url": f"{explorer}/tx/{batch['blockchain_tx_hash']}"
        if explorer and batch.get("blockchain_tx_hash") else None,
        "explorer_block_url": f"{explorer}/block/{batch['blockchain_block_number']}"
        if explorer and batch.get("blockchain_block_number") is not None else None,
        "explorer_contract_url": f"{explorer}/address/{batch['blockchain_contract_address']}"
        if explorer and batch.get("blockchain_contract_address") else None,
    }


@public_response
def audit_action(action_id: str) -> dict:
    manager = pipeline.AUDIT_BATCH_MANAGER
    record = manager.audit_store.get(action_id)
    if record is None:
        raise LookupError(f"Unknown audit action: {action_id}")
    return {"record": record, "record_hash": hash_record(record),
            "batch_status": manager.record_status(action_id)}


def _audit_action_proof(action_id: str, record_to_verify: dict | None = None) -> dict:
    manager = pipeline.AUDIT_BATCH_MANAGER
    record = manager.audit_store.get(action_id)
    if record is None:
        raise LookupError(f"Unknown audit action: {action_id}")
    candidate = record if record_to_verify is None else record_to_verify
    status = manager.record_status(action_id)
    result = {
        "action_id": action_id,
        "record": record,
        "record_hash": hash_record(candidate),
        "proof_siblings": [],
        "calculated_root": None,
        "blockchain_root": None,
        "batch_id": None,
        "result": "PENDING",
        "blockchain": None,
    }
    if status is None:
        raise LookupError(f"Unknown audit action: {action_id}")
    if status["status"] == "PENDING":
        return result

    batch = status["batch"]
    proof = manager.generate_proof(action_id)
    local_proof_valid = (
        candidate.get("action_id") == action_id
        and verify_merkle_proof(candidate, proof, proof["merkle_root"])
    )
    result.update({
        "proof_siblings": proof["siblings"],
        # Position and batch size let an outside verifier check the proof's
        # shape and compare the size with the logCount anchored on-chain.
        "leaf_index": proof["leaf_index"],
        "leaf_count": proof["leaf_count"],
        "calculated_root": proof["merkle_root"] if local_proof_valid else None,
        "batch_id": batch["batch_id"],
    })
    if batch["status"] != "ANCHORED":
        result["result"] = "TAMPERED" if not local_proof_valid else (
            "ANCHOR FAILED" if batch.get("anchor_error") else "PENDING"
        )
        return result

    validate_provenance(batch, read_object(_deployment_path()), prefix="blockchain_")
    blockchain_root = None
    try:
        with LOCK, canonical_context():
            web3, contract, _, _ = chain.contract_context()
            onchain_batch = contract.functions.auditBatches(batch_key(batch["batch_id"])).call()
            if onchain_batch[6]:
                blockchain_root = Web3.to_hex(onchain_batch[0])
    except Exception:
        pass
    result["blockchain_root"] = blockchain_root
    result["blockchain"] = proof.get("blockchain")
    if not local_proof_valid:
        result["result"] = "TAMPERED"
    elif blockchain_root is None:
        result["result"] = "VERIFY FAILED"
    elif blockchain_root.lower() != proof["merkle_root"].lower():
        result["result"] = "TAMPERED"
    elif verify_anchored_proof(candidate, proof):
        result["result"] = "VERIFIED"
    else:
        result["result"] = "VERIFY FAILED"
    return result


@public_response
def audit_action_proof(action_id: str) -> dict:
    with LOCK, canonical_context():
        return _audit_action_proof(action_id)


@public_response
def verify_audit_action(action_id: str, record_override: dict | None = None) -> dict:
    with LOCK, canonical_context():
        return _audit_action_proof(action_id, record_override)

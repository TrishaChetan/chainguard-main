"""ChainGuard-AI presentation API. Run from the project root with Uvicorn."""

import asyncio
import logging
import json
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from backend.core.blockchain.evidence import EvidenceError

from backend.core.blockchain.diagnostics import safe_error, public_data, redact_text
from backend.api import services
from backend.api.security import BodySizeLimitMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware
from backend.api.schemas import ActionInput, AuditVerifyInput, GovernanceStreamRequest, IncidentPauseInput
from backend.core.authorization.authentication import AuthenticationError

app = FastAPI(title="ChainGuard-AI API", version="1.0.0")
logger = logging.getLogger(__name__)


@app.exception_handler(AuthenticationError)
async def authentication_error(request, exc):
    return JSONResponse(status_code=401, content={"detail": {"code": str(exc)}})


def authentication_header(value):
    if value is None:
        return None
    try:
        if len(value) > 4096:
            raise ValueError()
        from backend.core.blockchain.evidence import decode_json
        parsed = decode_json(value)
        if not isinstance(parsed, dict):
            raise ValueError()
        return parsed
    except (ValueError, TypeError):
        raise AuthenticationError("INVALID_AUTHENTICATION") from None


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    # Never echo rejected bodies (including non-finite values or credentials).
    details = [{"loc": error["loc"], "type": error["type"], "msg": redact_text(error["msg"])} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": details})


@app.exception_handler(EvidenceError)
async def evidence_error(request, exc):
    return JSONResponse(status_code=exc.status_code, content={"detail": {"code": exc.code}})


@app.exception_handler(TimeoutError)
@app.exception_handler(ConnectionError)
@app.exception_handler(RuntimeError)
async def provider_unavailable(request, exc):
    diagnostic = safe_error(exc)
    logger.error("Request failed: %s", diagnostic)
    return JSONResponse(status_code=503, content={"detail": {"code": diagnostic.split(":", 1)[0]}})
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    # Only what the dashboard and signed clients actually send.
    allow_headers=["Content-Type", "X-ChainGuard-Authentication"],
)
# Outermost last: rate limit first, then size limit, then headers on every
# response (including 413/429 and CORS preflights).
app.add_middleware(BodySizeLimitMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


@app.get("/api/health")
def health():
    return services.health()


@app.get("/api/system/overview")
def overview():
    return services.overview()


@app.get("/api/agents")
def agents():
    return services.agents()


@app.get("/api/agents/{agent_id}/credentials")
def agent_credentials(agent_id: str):
    try:
        return services.agent_credentials(agent_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.get("/api/swarm/runs")
def swarm_runs():
    return services.swarm_runs()


@app.get("/api/swarm/latest")
def swarm_latest():
    try:
        return services.swarm_run()
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.get("/api/swarm/runs/{run_id}")
def swarm_run(run_id: str):
    try:
        return services.swarm_run(run_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.get("/api/incident")
def incident_status():
    return services.incident_status()


@app.post("/api/incident/pause")
def incident_pause(request: IncidentPauseInput, x_chainguard_authentication: str | None = Header(default=None)):
    """Enter incident mode. Requires a ROOT_AUTHORIZER-signed `incident_pause`
    envelope for payload {"reason": reason}."""
    return services.incident_toggle(True, authentication_header(x_chainguard_authentication), request.reason)


@app.post("/api/incident/unpause")
def incident_unpause(x_chainguard_authentication: str | None = Header(default=None)):
    """Leave incident mode. Requires a ROOT_AUTHORIZER-signed `incident_unpause` envelope for payload {}."""
    return services.incident_toggle(False, authentication_header(x_chainguard_authentication))


@app.get("/api/quarantine")
def quarantined_agents():
    return services.quarantined_agents()


@app.get("/api/agents/{agent_id}/quarantine")
def quarantine_status(agent_id: str):
    return services.quarantine_status(agent_id)


@app.post("/api/agents/{agent_id}/release")
def release_quarantine(agent_id: str, x_chainguard_authentication: str | None = Header(default=None)):
    """Lift a circuit-breaker quarantine. Requires a ROOT_AUTHORIZER-signed
    `release_quarantine` envelope for payload {"agent_id": agent_id}."""
    try:
        return services.release_quarantine(agent_id, authentication_header(x_chainguard_authentication))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.get("/api/trace")
def trace_authority(agent_id: str, permission: str):
    return services.trace_authority(agent_id, permission)


@app.get("/api/trace/scenario/{scenario_name}")
def trace_scenario_action(scenario_name: str):
    if scenario_name not in services.SCENARIOS:
        raise HTTPException(status_code=404, detail="Unknown scenario")
    return services.trace_scenario_action(scenario_name)


@app.get("/api/delegation-graph")
def delegation_graph():
    return services.delegation_graph()


@app.get("/api/metrics")
def metrics():
    return services.metrics()


@app.get("/api/revocation/{agent_id}")
def revocation(agent_id: str):
    return services.revocation(agent_id)


@app.get("/api/final-report")
def final_report():
    return services.final_report()


@app.get("/api/audit/status")
def audit_status():
    return services.audit_status()


@app.get("/api/audit/logs")
def audit_logs(limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    return services.audit_logs(limit=limit, offset=offset)


@app.get("/api/audit/chain")
def audit_chain():
    """Pin `head` now; a later export that lacks it, or differs, was truncated or rewritten."""
    return services.audit_chain()


@app.get("/api/audit/batches")
def audit_batches(limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    return services.audit_batches(limit=limit, offset=offset)


@app.get("/api/audit/batches/{batch_id}")
def audit_batch(batch_id: str):
    try:
        return services.audit_batch(batch_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.get("/api/audit/actions/{action_id}")
def audit_action(action_id: str):
    try:
        return services.audit_action(action_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.get("/api/audit/actions/{action_id}/proof")
def audit_action_proof(action_id: str):
    try:
        return services.audit_action_proof(action_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.post("/api/audit/actions/{action_id}/verify")
def verify_audit_action(action_id: str, request: AuditVerifyInput | None = None):
    try:
        return services.verify_audit_action(
            action_id, request.record_override if request is not None else None,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=safe_error(exc)) from None


@app.post("/api/governance/evaluate")
def evaluate(action: ActionInput, x_chainguard_authentication: str | None = Header(default=None)):
    return services.evaluate(action, authentication_header(x_chainguard_authentication))


@app.post("/api/scenarios/{scenario_name}")
def scenario(scenario_name: str):
    if scenario_name not in services.SCENARIOS:
        raise HTTPException(status_code=404, detail="Unknown scenario")
    return services.run_scenario(scenario_name)


@app.websocket("/ws/governance")
async def governance_stream(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            try:
                request = GovernanceStreamRequest.model_validate(await websocket.receive_json())
                if bool(request.scenario) == bool(request.action):
                    raise ValueError("Provide exactly one scenario or action")
                if request.scenario and request.scenario not in services.SCENARIOS:
                    raise ValueError("Unknown scenario")
                incoming = services.scenario_action(request.scenario) if request.scenario else request.action.model_dump(exclude_none=True)
                await websocket.send_json({"event": "ACTION_RECEIVED", "status": "RECEIVED", "scenario": request.scenario,
                                           "actor": incoming["actor"], "action": incoming["action"], "timestamp": incoming.get("timestamp")})
                if request.scenario:
                    result = await asyncio.to_thread(services.run_scenario, request.scenario)
                    verdict = result["verdict"]
                else:
                    verdict = await asyncio.to_thread(services.evaluate, request.action, request.authentication)
                for event in services.stage_events(verdict):
                    await websocket.send_json(public_data(event))
            except WebSocketDisconnect:
                return
            except Exception as exc:
                await websocket.send_json({"event": "ERROR", "detail": safe_error(exc)})
    except WebSocketDisconnect:
        return

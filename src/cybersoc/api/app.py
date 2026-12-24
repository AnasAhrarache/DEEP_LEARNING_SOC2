"""The HTTP API. Start it with: python -m cybersoc.api"""
import asyncio
import json
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from starlette.middleware.trustedhost import TrustedHostMiddleware

from cybersoc.sandbox.runner import DockerSandbox, Sandbox, SandboxUnavailable
from cybersoc.security.policy import load_policy
from cybersoc.security.redaction import Redactor
from cybersoc.shared.contracts import Alert, AuditEvent, ExperimentResult, InvestigationConfig
from cybersoc.shared.factory import Runtime, Settings, build_runtime

from .approvals import ApprovalService, NotFound, Refused
from .audit_access import AuditReader
from .auth import COOKIE, AuthService, TooManyAttempts, User
from .config import PlatformSettings
from .database import Database
from .investigations import (
    INPUT_BLOCKED,
    TERMINAL,
    Conflict,
    InputRefused,
    InvestigationService,
    alert_view,
    load_jsonl,
    mock_backends,
)

log = logging.getLogger(__name__)
_RESULTS = TypeAdapter(list[ExperimentResult])
_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; object-src 'none'; "
                               "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
}


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginBody(Body):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class InvestigateBody(Body):
    alert_id: str = Field(max_length=64)
    config: InvestigationConfig = Field(default_factory=InvestigationConfig)


class ApproveBody(Body):
    comment: str = Field(max_length=1000)
    action_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class RejectBody(Body):
    comment: str = Field(max_length=1000)


def _read_results(path: str) -> dict[str, Any]:
    if not Path(path).is_file():
        return {"path": path, "error": "The results file does not exist", "results": []}
    try:
        results = _RESULTS.validate_json(Path(path).read_bytes())
    except ValueError as exc:
        return {"path": path, "error": f"The results file is not valid: {str(exc)[:300]}", "results": []}
    return {"path": path, "error": None, "results": [
        r.model_dump(mode="json") | {"is_sample": r.label.upper().startswith("SAMPLE")} for r in results]}


def create_app(settings: Settings | None = None, platform: PlatformSettings | None = None, *,
               runtime: Runtime | None = None, sandbox: Sandbox | None = None) -> FastAPI:
    platform = platform or PlatformSettings()
    runtime = runtime or build_runtime(settings)
    settings = runtime.settings
    alerts = {a.id: a for a in load_jsonl(settings.alerts_path, Alert.model_validate_json)}
    policy = load_policy()
    redactor = Redactor(policy.sensitive_fields)
    db = Database(settings.database_path)
    auth = AuthService(db, platform.session_hours)
    sandbox = sandbox or DockerSandbox(timeout_s=platform.sandbox_timeout_s)
    investigations = InvestigationService(db, runtime, alerts, redactor, workers=platform.workers,
                                          max_queue=platform.max_queue)
    approvals = ApprovalService(db, runtime, sandbox, policy, alerts.values(),
                                approval_minutes=platform.approval_minutes)
    audit = AuditReader(runtime.audit, redactor)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await run_in_threadpool(investigations.recover)
        await run_in_threadpool(approvals.recover)
        investigations.start_workers()
        yield
        investigations.stop_workers()

    app = FastAPI(title="CyberSOC AI", lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url="/api/openapi.json")
    app.state.auth, app.state.approvals, app.state.investigations = auth, approvals, investigations
    app.state.database = db

    # ---------- HTTP protection ----------
    @app.middleware("http")
    async def protect(request: Request, call_next: Callable[[Request], Any]) -> Response:
        origin = request.headers.get("origin")
        own = f"{request.url.scheme}://{request.headers.get('host', '')}"
        # The cookie is SameSite=Strict, but every port of localhost is the same site: check the origin too.
        if request.method not in ("GET", "HEAD", "OPTIONS") and origin and origin != own \
                and origin not in platform.cors_origins:
            return JSONResponse({"detail": "Request from an unknown origin"}, status_code=403)
        response = await call_next(request)
        for name, value in _HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.add_middleware(CORSMiddleware, allow_origins=platform.cors_origins, allow_credentials=True,
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type"])
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    for error, status in ((Conflict, 409), (InputRefused, 422), (Refused, 409), (NotFound, 404), (SandboxUnavailable, 503)):
        app.add_exception_handler(error, lambda _, exc, status=status: JSONResponse(
            {"detail": str(exc)}, status_code=status))

    def current_user(request: Request) -> User:
        user = auth.user_for(request.cookies.get(COOKIE))
        if user is None:
            raise HTTPException(401, "Sign in first. The session may have expired")
        return user

    def approver(user: Annotated[User, Depends(current_user)]) -> User:
        if user.role != "approver":
            runtime.audit.append(AuditEvent(event_type="approval", actor=user.username,
                                            payload={"decision": "refused", "reason": "role is not approver"}))
            raise HTTPException(403, "This needs the approver role")
        return user

    Signed = Annotated[User, Depends(current_user)]
    Approver = Annotated[User, Depends(approver)]

    # ---------- session ----------
    @app.post("/api/login")
    def login(body: LoginBody, response: Response) -> User:
        try:
            session = auth.login(body.username, body.password)
        except TooManyAttempts:
            raise HTTPException(429, "Too many attempts. Wait a few minutes") from None
        runtime.audit.append(AuditEvent(event_type="login", actor=body.username,
                                        payload={"success": session is not None}))
        if session is None:
            raise HTTPException(401, "Wrong name or password")
        token, user = session
        # No "secure" flag: the application is served over plain HTTP on 127.0.0.1 only.
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/api",
                            max_age=int(platform.session_hours * 3600))
        return user

    @app.post("/api/logout")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        auth.logout(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE, path="/api")
        return {"ok": True}

    @app.get("/api/me")
    def me(user: Signed) -> User:
        return user

    # ---------- system ----------
    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/system")
    def system(user: Signed) -> dict[str, Any]:
        try:
            sandbox.check()
            sandbox_status = {"ready": True, "message": "Ready"}
        except SandboxUnavailable as exc:
            sandbox_status = {"ready": False, "message": str(exc)}
        names = ("model", "retriever", "graph", "engine", "guard", "audit")
        return {"backends": {n: getattr(settings, f"{n}_backend") for n in names},
                "mock_backends": mock_backends(runtime), "model_name": settings.model_name,
                "sandbox": sandbox_status}

    @app.get("/api/metrics")
    def metrics(user: Signed) -> dict[str, Any]:
        history = investigations.history(limit=10_000)
        done = [i for i in history if i["outcome"]]
        states: dict[str, int] = {}
        for action in approvals.list(limit=10_000):
            states[action["state"]] = states.get(action["state"], 0) + 1
        by_status: dict[str, int] = {}
        for inv in history:
            by_status[inv["status"]] = by_status.get(inv["status"], 0) + 1
        return {"alerts": len(alerts), "investigations": by_status, "actions": states,
                "out_of_scope": sum(i["outcome"]["kind"] == "out_of_scope" for i in done),
                "mean_latency_ms": sum(i["latency_ms"] for i in done) / len(done) if done else None}

    @app.get("/api/monitoring")
    def monitoring(user: Signed, include_simulated: bool = False) -> dict[str, Any]:
        """Only recorded values. null means "not available": nothing is estimated."""
        blocked = audit.count(INPUT_BLOCKED)
        guard_is_real = settings.guard_backend != "mock"
        return investigations.monitoring(include_simulated) | {
            "include_simulated": include_simulated,
            "blocked_inputs": blocked if blocked or guard_is_real else None}

    # ---------- alerts ----------
    @app.get("/api/alerts")
    def list_alerts(user: Signed, q: Annotated[str, Query(max_length=200)] = "", source: str = "",
                    status: str = "") -> dict[str, Any]:
        latest = investigations.latest_by_alert()
        items = []
        for alert in alerts.values():
            view = alert_view(alert, redactor)
            inv = latest.get(alert.id)
            text = json.dumps([view[k] for k in ("id", "title", "description", "entities", "events")],
                              ensure_ascii=False).casefold()
            if q.casefold() not in text or (source and alert.source != source) \
                    or (status and (inv["status"] if inv else "new") != status):
                continue
            items.append({k: view[k] for k in ("id", "timestamp", "source", "title")} | {"investigation": inv})
        items.sort(key=lambda a: a["timestamp"], reverse=True)
        return {"items": items, "sources": sorted({a.source for a in alerts.values()})}

    def find_alert(alert_id: str) -> Alert:
        if alert_id not in alerts:
            raise HTTPException(404, "Unknown alert")
        return alerts[alert_id]

    @app.get("/api/alerts/{alert_id}")
    def get_alert(alert_id: str, user: Signed) -> dict[str, Any]:
        return alert_view(find_alert(alert_id), redactor) | {"history": investigations.history(alert_id)}

    # ---------- investigations ----------
    @app.post("/api/investigations", status_code=202)
    def start(body: InvestigateBody, user: Signed) -> dict[str, str]:
        return {"id": investigations.start(find_alert(body.alert_id), body.config, user.username)}

    @app.get("/api/investigations")
    def list_investigations(user: Signed, alert_id: str | None = None) -> list[dict[str, Any]]:
        return investigations.history(alert_id)

    @app.get("/api/investigations/{inv_id}")
    def get_investigation(inv_id: str, user: Signed) -> dict[str, Any]:
        view = investigations.get(inv_id)
        if view is None:
            raise HTTPException(404, "Unknown investigation")
        return view | {"actions": approvals.list(investigation_id=inv_id)}

    @app.get("/api/investigations/{inv_id}/events")
    async def progress(inv_id: str, request: Request, user: Signed) -> StreamingResponse:
        if await run_in_threadpool(investigations.status, inv_id) is None:
            raise HTTPException(404, "Unknown investigation")
        last = request.headers.get("last-event-id", "0")
        start_after = int(last) if last.isdigit() else 0

        async def stream() -> AsyncIterator[str]:
            position, previous, quiet = start_after, None, 0
            while not await request.is_disconnected():
                # The status is read first, so that no step can be missed after the last one.
                status = await run_in_threadpool(investigations.status, inv_id)
                for position, step in await run_in_threadpool(investigations.steps, inv_id, position):
                    yield f"id: {position}\nevent: step\ndata: {json.dumps(step)}\n\n"
                if status != previous:
                    yield f"event: status\ndata: {json.dumps({'status': status})}\n\n"
                    previous, quiet = status, 0
                if status in TERMINAL:
                    yield "event: done\ndata: {}\n\n"
                    return
                quiet += 1
                if quiet % 50 == 0:
                    yield ": still working\n\n"
                await asyncio.sleep(0.3)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    # ---------- graph ----------
    @app.get("/api/graph/neighbors")
    def neighbors(user: Signed, node_id: Annotated[str, Query(min_length=1, max_length=300)],
                  depth: Annotated[int, Query(ge=1, le=3)] = 1,
                  limit: Annotated[int, Query(ge=1, le=100)] = 50) -> dict[str, Any]:
        graph = runtime.graph.neighbors(node_id, depth=depth, limit=limit)
        ids = {n.id for n in graph.nodes}
        edges = {(e.source, e.target, e.type) for e in graph.edges if e.source in ids and e.target in ids}
        return {"nodes": [{"id": n.id, "label": n.label, "properties": redactor.value(n.properties)}
                          for n in graph.nodes],
                "edges": [{"source": s, "target": t, "type": k} for s, t, k in sorted(edges)]}

    # ---------- actions ----------
    @app.get("/api/actions")
    def list_actions(user: Signed, state: str | None = None) -> list[dict[str, Any]]:
        return approvals.list(state)

    @app.get("/api/actions/{uid}")
    def get_action(uid: str, user: Signed) -> dict[str, Any]:
        return approvals.get(uid)

    @app.post("/api/actions/{uid}/approve")
    def approve(uid: str, body: ApproveBody, user: Approver) -> dict[str, Any]:
        return approvals.approve(uid, user, body.comment, body.action_hash)

    @app.post("/api/actions/{uid}/reject")
    def reject(uid: str, body: RejectBody, user: Approver) -> dict[str, Any]:
        return approvals.reject(uid, user, body.comment)

    @app.post("/api/actions/{uid}/execute")
    def execute(uid: str, user: Approver) -> dict[str, Any]:
        return approvals.execute(uid, user)

    # ---------- audit ----------
    @app.get("/api/audit")
    def audit_entries(user: Signed, investigation_id: str | None = None, event_type: str | None = None,
                      limit: Annotated[int, Query(ge=1, le=500)] = 100,
                      before: Annotated[int | None, Query(ge=1)] = None) -> list[dict[str, Any]]:
        ids = investigations.audit_ids(investigation_id) if investigation_id else None
        return audit.entries(investigation_ids=ids, event_type=event_type, limit=limit, before=before)

    @app.get("/api/audit/verify")
    def verify(user: Signed,
               expected_head: Annotated[str | None, Query(pattern=r"^[0-9a-f]{64}$")] = None) -> dict[str, Any]:
        return audit.verify(expected_head)

    # ---------- experiments ----------
    @app.get("/api/experiments")
    def experiments(user: Signed) -> dict[str, Any]:
        return {"main": _read_results(settings.results_path),
                "security": _read_results(platform.security_results_path),
                "security_questions": _read_results(platform.security_questions_results_path)}

    # ---------- built dashboard ----------
    dist = Path(platform.frontend_dist).resolve()

    @app.get("/{path:path}", include_in_schema=False)
    def dashboard(path: str) -> Response:
        if path == "api" or path.startswith("api/"):
            raise HTTPException(404, "Unknown address")
        target = (dist / path).resolve()
        if path and target.is_relative_to(dist) and target.is_file():
            return FileResponse(target)
        if (dist / "index.html").is_file():
            return FileResponse(dist / "index.html", headers={"Cache-Control": "no-cache"})
        return JSONResponse({"detail": "The dashboard is not built. Run scripts/platform/setup.ps1"}, 404)

    return app

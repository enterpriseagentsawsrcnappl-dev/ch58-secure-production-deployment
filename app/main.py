"""HTTP API for the secure production deployment pipeline. Swagger UI at /docs, OpenAPI at /openapi.json.

The caller identifies itself with X-Principal-Id (set by the gateway). No model decides releases.
Errors use the envelope {"code", "message"}.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import mcp_server
from app import tools
from app.agent import ReleasePipeline
from app.config import Settings, get_settings
from app.llm import build_summarizer
from app.seed import ADVISORIES, seed
from app.store import Store, build_store
from app.tools import ToolError

app = FastAPI(
    title="Secure Production Deployment Pipeline (ch58)",
    version="0.1.0",
    description="Builds and scans an agent image record, runs policy and contract checks, requires a security "
                "approval, deploys blue/green and rolls back in one step. No model decides releases. "
                "Synthetic data only. PRD: PRD-CH58-SECURE-PRODUCTION-DEPLOYMENT.",
)

STATUS_FOR_CODE = {"unauthenticated": 401, "forbidden": 403, "not_found": 404, "conflict": 409, "invalid": 422}


class ErrorOut(BaseModel):
    code: str
    message: str


class StaffOut(BaseModel):
    id: str
    name: str
    role: str


class PackageIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    version: str = Field(min_length=1, max_length=40)


class IngressIn(BaseModel):
    cidr: str = Field(max_length=40)
    port: int = Field(ge=1, le=65535)


class ManifestIn(BaseModel):
    service: str = Field(min_length=1, max_length=60, examples=["claims-status-agent"])
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$", examples=["1.2.3"])
    iam_actions: list[str] = Field(default_factory=list, description="IAM actions the agent role needs.")
    encryption: bool = Field(default=True, description="Encryption at rest enabled.")
    ingress: list[IngressIn] = Field(default_factory=list)
    health_path: str = Field(default="/health/live")
    contract_paths: list[str] = Field(default_factory=list, description="API paths covered by contract tests.")
    packages: list[PackageIn] = Field(default_factory=list, description="Packages scanned for advisories.")
    health_probe: str = Field(default="pass", pattern="^(pass|fail)$",
                              description="Simulated health probe result for the idle slot (demo only).")


class TestReportIn(BaseModel):
    unit_passed: int = Field(ge=0)
    unit_failed: int = Field(ge=0)
    contract_passed: bool


class BuildIn(BaseModel):
    commit: str = Field(min_length=7, max_length=40, examples=["a1b2c3d"])
    manifest: ManifestIn
    test_report: TestReportIn


class BuildOut(BaseModel):
    id: str
    commit: str
    service: str
    version: str
    digest: str
    manifest: dict[str, Any]
    test_report: dict[str, Any]
    log: list[str] = Field(description="Build log with secrets redacted.")
    created_by: str


class ReleaseRunIn(BaseModel):
    build_id: str


class ReleaseOut(BaseModel):
    id: str
    build_id: str
    service: str
    version: str
    status: str
    findings: list[dict[str, Any]]
    checks: list[dict[str, Any]]
    approver: str | None = None
    approved_at: str | None = None
    run_by: str | None = None
    note: str | None = None
    scanner: str | None = None
    trace: list[str] = Field(default_factory=list)


class ApprovalIn(BaseModel):
    note: str = Field(min_length=1, max_length=300)


class RollbackOut(BaseModel):
    from_release: str | None
    active_slot: str
    seconds: float
    within_budget: bool
    by: str


class SlotOut(BaseModel):
    image_ref: str | None = None
    version: str | None = None
    release_id: str | None = None


class EnvironmentOut(BaseModel):
    id: str
    active: str
    previous_slot: str | None = None
    slots: dict[str, SlotOut]


_state: dict[str, Any] = {}


def get_store() -> Store:
    return _state["store"]


def get_principal(request: Request) -> str:
    principal = request.headers.get("X-Principal-Id")
    if not principal:
        raise ToolError("unauthenticated", "X-Principal-Id header is required")
    return principal


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


@app.on_event("startup")
def startup() -> None:
    settings: Settings = get_settings()
    store = build_store(settings.database_url)
    seed(store)
    _state["store"] = store
    _state["pipeline"] = ReleasePipeline(store, tools.OfflineScanner(ADVISORIES), build_summarizer(settings))
    _state["secrets"] = tools.OfflineSecrets({"DB_PASSWORD": "synthetic-demo-only"})
    mcp_server.bind(store, _state["pipeline"], _state["secrets"], settings)


@app.exception_handler(ToolError)
async def tool_error(request: Request, exc: ToolError) -> JSONResponse:
    return JSONResponse(status_code=STATUS_FOR_CODE.get(exc.code, 400), content={"code": exc.code, "message": exc.message})


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    first = exc.errors()[0]
    where = ".".join(str(part) for part in first.get("loc", []))
    return JSONResponse(status_code=422, content={"code": "invalid", "message": f"{where}: {first.get('msg')}"})


@app.get("/health/live", tags=["health"], summary="Liveness probe")
def live() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready", tags=["health"], summary="Readiness probe")
def ready() -> dict[str, Any]:
    settings = get_settings()
    return {"status": "ok", "model": settings.model_provider, "store": "postgres" if settings.database_url else "memory"}


@app.get("/v1/me", response_model=StaffOut, tags=["identity"], summary="Who the caller is and its role",
         responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}})
def me(principal: str = Depends(get_principal), store: Store = Depends(get_store)) -> StaffOut:
    return StaffOut(**tools.require_role(store, principal, tools.ALL_ROLES))


@app.post("/v1/builds", response_model=BuildOut, status_code=201, tags=["builds"],
          summary="Record a build: digest, redacted log, test report (release engineer)",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 422: {"model": ErrorOut}})
def create_build(body: BuildIn, principal: str = Depends(get_principal), store: Store = Depends(get_store)) -> BuildOut:
    build = tools.create_build(store, principal, body.manifest.model_dump(), body.test_report.model_dump(),
                               _state["secrets"], body.commit)
    return BuildOut(**build)


@app.get("/v1/builds/{build_id}", response_model=BuildOut, tags=["builds"], summary="Get one build",
         responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 404: {"model": ErrorOut}})
def get_build(build_id: str, principal: str = Depends(get_principal), store: Store = Depends(get_store)) -> BuildOut:
    tools.require_role(store, principal, tools.ALL_ROLES)
    return BuildOut(**tools.get_build(store, build_id))


@app.post("/v1/releases", response_model=ReleaseOut, tags=["releases"],
          summary="Run the pipeline for a build: scan, checks, approval gate, blue/green deploy (release engineer)",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 404: {"model": ErrorOut}})
def run_release(body: ReleaseRunIn, principal: str = Depends(get_principal)) -> ReleaseOut:
    return ReleaseOut(**_state["pipeline"].run(principal, body.build_id))


@app.get("/v1/releases", response_model=list[ReleaseOut], tags=["releases"], summary="List releases",
         responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}})
def list_releases(principal: str = Depends(get_principal), store: Store = Depends(get_store)) -> list[ReleaseOut]:
    tools.require_role(store, principal, tools.ALL_ROLES)
    return [ReleaseOut(**r) for r in sorted(store.list("release"), key=lambda r: r["id"])]


@app.get("/v1/releases/{release_id}", response_model=ReleaseOut, tags=["releases"], summary="Get one release",
         responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 404: {"model": ErrorOut}})
def get_release(release_id: str, principal: str = Depends(get_principal), store: Store = Depends(get_store)) -> ReleaseOut:
    tools.require_role(store, principal, tools.ALL_ROLES)
    release = store.get("release", release_id)
    if release is None:
        raise ToolError("not_found", "release not found")
    return ReleaseOut(**release)


@app.post("/v1/releases/{release_id}/approval", response_model=ReleaseOut, tags=["releases"],
          summary="Security reviewer approves a release that is awaiting approval",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 404: {"model": ErrorOut}, 409: {"model": ErrorOut}})
def approve(release_id: str, body: ApprovalIn, principal: str = Depends(get_principal),
            store: Store = Depends(get_store)) -> ReleaseOut:
    return ReleaseOut(**tools.approve_release(store, principal, release_id, body.note, _now_iso()))


@app.post("/v1/rollbacks", response_model=RollbackOut, tags=["environments"],
          summary="Roll production back to the previous slot in one step (on-call or release engineer)",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 409: {"model": ErrorOut}})
def rollback(principal: str = Depends(get_principal), store: Store = Depends(get_store)) -> RollbackOut:
    record = tools.rollback(store, principal, get_settings().rollback_budget_seconds, time.monotonic)
    return RollbackOut(**record)


@app.get("/v1/environments/prod", response_model=EnvironmentOut, tags=["environments"],
         summary="Production slots: which one is live and what each holds",
         responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}})
def environment(principal: str = Depends(get_principal), store: Store = Depends(get_store)) -> EnvironmentOut:
    tools.require_role(store, principal, tools.ALL_ROLES)
    return EnvironmentOut(**tools.get_environment(store))

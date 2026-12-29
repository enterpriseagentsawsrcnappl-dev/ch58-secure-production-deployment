"""MCP server exposing the release tools (Model Context Protocol, official Python SDK / FastMCP).

Run over stdio for an MCP client:  python -m app.mcp_server
Each tool takes `principal_id`, which the host verifies; the tool checks the role before acting.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from mcp.server.fastmcp import FastMCP

from app import tools
from app.agent import ReleasePipeline
from app.config import Settings, get_settings
from app.llm import build_summarizer
from app.seed import ADVISORIES, seed
from app.store import Store, build_store

mcp = FastMCP("secure-production-deployment")
_store: Store | None = None
_pipeline: ReleasePipeline | None = None
_secrets: tools.SecretProvider | None = None
_settings: Settings | None = None


def bind(store: Store, pipeline: ReleasePipeline, secrets: tools.SecretProvider, settings: Settings) -> None:
    global _store, _pipeline, _secrets, _settings
    _store, _pipeline, _secrets, _settings = store, pipeline, secrets, settings


def _s() -> Store:
    global _store
    if _store is None:
        settings = get_settings()
        store = build_store(settings.database_url)
        seed(store)
        bind(store, ReleasePipeline(store, tools.OfflineScanner(ADVISORIES), build_summarizer(settings)),
             tools.OfflineSecrets({"DB_PASSWORD": "synthetic-demo-only"}), settings)
    assert _store is not None
    return _store


@mcp.tool(name="build.record")
def build_record(principal_id: str, commit: str, manifest: dict[str, Any], test_report: dict[str, Any]) -> dict[str, Any]:
    """Record a build with its digest, redacted log and test report. Release engineer only."""
    _s()
    assert _secrets is not None
    return tools.create_build(_s(), principal_id, manifest, test_report, _secrets, commit)


@mcp.tool(name="release.run")
def release_run(principal_id: str, build_id: str) -> dict[str, Any]:
    """Run the release pipeline for a build. Stops at the approval gate. Release engineer only."""
    _s()
    assert _pipeline is not None
    return _pipeline.run(principal_id, build_id)


@mcp.tool(name="release.approve")
def release_approve(principal_id: str, release_id: str, note: str) -> dict[str, Any]:
    """Security review approval for a release awaiting approval. Security reviewer only."""
    return tools.approve_release(_s(), principal_id, release_id, note, datetime.now(UTC).isoformat())


@mcp.tool(name="rollback.run")
def rollback_run(principal_id: str) -> dict[str, Any]:
    """Roll production back one step. On-call or release engineer."""
    return tools.rollback(_s(), principal_id, get_settings().rollback_budget_seconds, time.monotonic)


@mcp.tool(name="environment.status")
def environment_status(principal_id: str) -> dict[str, Any]:
    """Which production slot is live and what each slot holds."""
    tools.require_role(_s(), principal_id, tools.ALL_ROLES)
    return tools.get_environment(_s())


if __name__ == "__main__":
    mcp.run()

import asyncio

from app import mcp_server
from app.agent import ReleasePipeline
from app.config import Settings
from app.llm import OfflineSummarizer
from app.seed import ADVISORIES, seed
from app.store import MemoryStore
from app.tools import OfflineScanner, OfflineSecrets
from tests.unit.conftest import ON_CALL


def _tool_names():
    return {t.name for t in asyncio.run(mcp_server.mcp.list_tools())}


def _bind():
    store = MemoryStore()
    seed(store)
    pipeline = ReleasePipeline(store, OfflineScanner(ADVISORIES), OfflineSummarizer())
    mcp_server.bind(store, pipeline, OfflineSecrets({"DB_PASSWORD": "x"}), Settings())


def test_mcp_server_exposes_the_five_release_tools():
    assert _tool_names() == {"build.record", "release.run", "release.approve", "rollback.run", "environment.status"}


def test_mcp_environment_tool_reads_the_bound_store():
    _bind()
    result = asyncio.run(mcp_server.mcp.call_tool("environment.status", {"principal_id": ON_CALL}))
    assert "blue" in str(result)

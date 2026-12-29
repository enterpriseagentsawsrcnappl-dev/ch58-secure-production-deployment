from app.agent import ReleasePipeline
from app.llm import OfflineSummarizer
from app.seed import ADVISORIES
from app import tools
from tests.unit.conftest import RELEASE_ENGINEER, SECURITY, new_build


def test_pipeline_trace_records_each_gate(store, secrets, pipeline):
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    assert release["trace"][0].startswith("build:")
    assert any(t.startswith("scan:") for t in release["trace"])
    assert any(t.startswith("checks:") for t in release["trace"])
    assert release["trace"][-1] == "approval:missing"


def test_pipeline_uses_no_model_and_runs_the_same_way_twice(store, secrets):
    pipeline = ReleasePipeline(store, tools.OfflineScanner(ADVISORIES), OfflineSummarizer())
    build = new_build(store, secrets)
    first = pipeline.run(RELEASE_ENGINEER, build["id"])
    second = pipeline.run(RELEASE_ENGINEER, build["id"])
    assert first["id"] == second["id"] and second["status"] == "awaiting_approval"


def test_deploy_happens_only_after_the_approval_gate(store, secrets, pipeline):
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    assert store.get("environment", "prod")["slots"]["green"]["release_id"] is None
    tools.approve_release(store, SECURITY, release["id"], "ok", "2026-03-01T10:00:00+00:00")
    pipeline.run(RELEASE_ENGINEER, release["build_id"])
    assert store.get("environment", "prod")["slots"]["green"]["release_id"] == release["id"]

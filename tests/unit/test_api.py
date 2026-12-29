import pytest
from fastapi.testclient import TestClient

from app import main
from app.agent import ReleasePipeline
from app.llm import OfflineSummarizer
from app.seed import ADVISORIES, seed
from app.store import MemoryStore
from app.tools import OfflineSecrets, OfflineScanner
from tests.unit.conftest import GOOD_TESTS, ON_CALL, RELEASE_ENGINEER, SECURITY, good_manifest

RE = {"X-Principal-Id": RELEASE_ENGINEER}
SR = {"X-Principal-Id": SECURITY}
OC = {"X-Principal-Id": ON_CALL}


@pytest.fixture
def client():
    store = MemoryStore()
    seed(store)
    main._state["store"] = store
    main._state["pipeline"] = ReleasePipeline(store, OfflineScanner(ADVISORIES), OfflineSummarizer())
    main._state["secrets"] = OfflineSecrets({"DB_PASSWORD": "synthetic-demo-only"})
    return TestClient(main.app)


def _build_body(**manifest):
    return {"commit": "a1b2c3d4", "manifest": good_manifest(**manifest), "test_report": GOOD_TESTS}


def test_health_and_identity(client):
    assert client.get("/health/live").json() == {"status": "ok"}
    assert client.get("/v1/me", headers=SR).json()["role"] == "security_reviewer"


def test_missing_and_unknown_principal(client):
    r = client.get("/v1/me")
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"
    assert client.get("/v1/me", headers={"X-Principal-Id": "NOBODY"}).status_code == 403


def test_manifest_validation_uses_the_envelope(client):
    r = client.post("/v1/builds", json=_build_body(version="latest"), headers=RE)
    assert r.status_code == 422 and r.json()["code"] == "invalid"


def test_build_endpoint_returns_digest_and_redacted_log(client):
    r = client.post("/v1/builds", json=_build_body(), headers=RE)
    body = r.json()
    assert r.status_code == 201 and body["digest"] and not any("synthetic-demo-only" in x for x in body["log"])


def test_build_endpoint_is_release_engineer_only(client):
    assert client.post("/v1/builds", json=_build_body(), headers=SR).status_code == 403


def test_full_release_through_the_api(client):
    build_id = client.post("/v1/builds", json=_build_body(), headers=RE).json()["id"]
    run = client.post("/v1/releases", json={"build_id": build_id}, headers=RE).json()
    assert run["status"] == "awaiting_approval" and run["approver"] is None
    assert client.post(f"/v1/releases/{run['id']}/approval", json={"note": "reviewed"}, headers=RE).status_code == 403
    approved = client.post(f"/v1/releases/{run['id']}/approval", json={"note": "reviewed"}, headers=SR).json()
    assert approved["approver"] == SECURITY
    deployed = client.post("/v1/releases", json={"build_id": build_id}, headers=RE).json()
    assert deployed["status"] == "deployed" and deployed["approver"] == SECURITY
    assert client.get("/v1/environments/prod", headers=OC).json()["active"] == "green"


def test_rollback_endpoint_is_within_budget(client):
    build_id = client.post("/v1/builds", json=_build_body(), headers=RE).json()["id"]
    run = client.post("/v1/releases", json={"build_id": build_id}, headers=RE).json()
    client.post(f"/v1/releases/{run['id']}/approval", json={"note": "ok"}, headers=SR)
    client.post("/v1/releases", json={"build_id": build_id}, headers=RE)
    r = client.post("/v1/rollbacks", headers=OC)
    assert r.status_code == 200 and r.json()["within_budget"] is True and r.json()["active_slot"] == "blue"


def test_rollback_without_previous_release_is_409(client):
    r = client.post("/v1/rollbacks", headers=OC)
    assert r.status_code == 409 and r.json()["code"] == "conflict"


def test_high_finding_is_reported_as_blocked(client):
    build_id = client.post("/v1/builds", json=_build_body(packages=[{"name": "libdemo-crypto", "version": "1.0.1"}]),
                           headers=RE).json()["id"]
    run = client.post("/v1/releases", json={"build_id": build_id}, headers=RE).json()
    assert run["status"] == "blocked" and run["findings"][0]["severity"] == "high"


def test_unknown_build_and_release_are_404(client):
    assert client.post("/v1/releases", json={"build_id": "nope"}, headers=RE).status_code == 404
    assert client.get("/v1/releases/nope", headers=RE).status_code == 404
    assert client.get("/v1/builds/nope", headers=RE).status_code == 404


def test_openapi_documents_every_route(client):
    spec = client.get("/openapi.json").json()
    for path in ("/v1/me", "/v1/builds", "/v1/builds/{build_id}", "/v1/releases", "/v1/releases/{release_id}",
                 "/v1/releases/{release_id}/approval", "/v1/rollbacks", "/v1/environments/prod"):
        operation = next(iter(spec["paths"][path].values()))
        assert operation["summary"] and operation["tags"], path
    assert client.get("/docs").status_code == 200

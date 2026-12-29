import pytest

from app import tools
from app.tools import ToolError
from tests.unit.conftest import GOOD_TESTS, ON_CALL, RELEASE_ENGINEER, SECURITY, good_manifest, new_build


def test_high_severity_finding_blocks_the_pipeline(store, secrets, pipeline):
    # PRD acceptance: a high-severity image finding blocks the pipeline.
    build = new_build(store, secrets, good_manifest(packages=[{"name": "libdemo-crypto", "version": "1.0.1"}]))
    release = pipeline.run(RELEASE_ENGINEER, build["id"])
    assert release["status"] == "blocked"
    assert release["findings"][0]["severity"] == "high"
    assert store.get("environment", "prod")["active"] == "blue"


def test_critical_finding_also_blocks(store, secrets, pipeline):
    build = new_build(store, secrets, good_manifest(packages=[{"name": "demo-parser", "version": "0.9.0"}]))
    assert pipeline.run(RELEASE_ENGINEER, build["id"])["status"] == "blocked"


def test_medium_finding_does_not_block_the_pipeline(store, secrets, pipeline):
    build = new_build(store, secrets, good_manifest(packages=[{"name": "pyyaml", "version": "5.3"}]))
    release = pipeline.run(RELEASE_ENGINEER, build["id"])
    assert release["status"] == "awaiting_approval"


def test_no_secret_appears_in_build_logs(store, secrets):
    # PRD acceptance: no secret appears in the build logs.
    build = new_build(store, secrets)
    assert not any("synthetic-demo-only" in line for line in build["log"])
    assert any("[REDACTED]" in line for line in build["log"])


def test_redaction_masks_key_shaped_and_labelled_secrets():
    text = "key AKIAABCDEFGHIJKLMNOP and password=hunter2 and token: abc123"
    masked = tools.redact(text, [])
    assert "AKIAABCDEFGHIJKLMNOP" not in masked and "hunter2" not in masked and "abc123" not in masked


def test_wildcard_iam_fails_the_policy_check():
    checks = {c["check"]: c["passed"] for c in tools.policy_checks({**good_manifest(iam_actions=["*"]),
                                                                    "image_ref": "x@sha256:" + "a" * 64})}
    assert checks["no_wildcard_iam"] is False


def test_public_ingress_fails_the_policy_check():
    manifest = {**good_manifest(ingress=[{"cidr": "0.0.0.0/0", "port": 443}]), "image_ref": "x@sha256:aa"}
    checks = {c["check"]: c["passed"] for c in tools.policy_checks(manifest)}
    assert checks["no_public_ingress"] is False


def test_unencrypted_image_fails_the_policy_check():
    manifest = {**good_manifest(encryption=False), "image_ref": "x@sha256:aa"}
    checks = {c["check"]: c["passed"] for c in tools.policy_checks(manifest)}
    assert checks["encryption_at_rest"] is False


def test_secret_in_manifest_fails_the_policy_check():
    manifest = {**good_manifest(iam_actions=["claims:Get", "password=hunter2"]), "image_ref": "x@sha256:aa"}
    checks = {c["check"]: c["passed"] for c in tools.policy_checks(manifest)}
    assert checks["no_secret_in_manifest"] is False


def test_digest_pinning_is_required():
    manifest = {**good_manifest(), "image_ref": "registry.example.test/claims-status-agent:latest"}
    checks = {c["check"]: c["passed"] for c in tools.policy_checks(manifest)}
    assert checks["image_pinned_by_digest"] is False


def test_failing_unit_tests_fail_the_contract_checks(store, secrets):
    build = new_build(store, secrets, tests={**GOOD_TESTS, "unit_failed": 1})
    checks = {c["check"]: c["passed"] for c in tools.contract_checks(build)}
    assert checks["unit_tests_pass"] is False


def test_failed_checks_stop_before_the_approval_gate(store, secrets, pipeline):
    build = new_build(store, secrets, good_manifest(iam_actions=["*"]))
    release = pipeline.run(RELEASE_ENGINEER, build["id"])
    assert release["status"] == "failed_checks" and release["approver"] is None


def test_release_stops_at_the_approval_gate_without_an_approver(store, secrets, pipeline):
    build = new_build(store, secrets)
    release = pipeline.run(RELEASE_ENGINEER, build["id"])
    assert release["status"] == "awaiting_approval"
    assert store.get("environment", "prod")["active"] == "blue"


def test_only_a_security_reviewer_can_approve(store, secrets, pipeline):
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    with pytest.raises(ToolError) as err:
        tools.approve_release(store, RELEASE_ENGINEER, release["id"], "ok", "2026-03-01T10:00:00+00:00")
    assert err.value.code == "forbidden"


def test_the_person_who_ran_the_release_cannot_approve_it(store, secrets, pipeline):
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    store.put("staff", {"id": "DUAL-1", "name": "Dual", "role": "security_reviewer"})
    release["run_by"] = "DUAL-1"
    store.put("release", release)
    with pytest.raises(ToolError) as err:
        tools.approve_release(store, "DUAL-1", release["id"], "ok", "2026-03-01T10:00:00+00:00")
    assert err.value.code == "forbidden"


def test_release_records_the_approver_and_deploys(store, secrets, pipeline):
    # PRD acceptance: every release records the approver.
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    tools.approve_release(store, SECURITY, release["id"], "scan and tests reviewed", "2026-03-01T10:00:00+00:00")
    done = pipeline.run(RELEASE_ENGINEER, release["build_id"])
    assert done["id"] == release["id"] and done["status"] == "deployed" and done["approver"] == SECURITY
    assert store.get("environment", "prod")["active"] == "green"


def test_blue_green_deploys_to_the_idle_slot_and_keeps_previous(store, secrets, pipeline):
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    tools.approve_release(store, SECURITY, release["id"], "ok", "2026-03-01T10:00:00+00:00")
    pipeline.run(RELEASE_ENGINEER, release["build_id"])
    env = store.get("environment", "prod")
    assert env["slots"]["green"]["version"] == "1.2.3" and env["slots"]["blue"]["version"] == "1.2.2"
    assert env["previous_slot"] == "blue"


def test_failed_health_probe_keeps_the_live_slot(store, secrets, pipeline):
    build = new_build(store, secrets, good_manifest(health_probe="fail"))
    release = pipeline.run(RELEASE_ENGINEER, build["id"])
    tools.approve_release(store, SECURITY, release["id"], "ok", "2026-03-01T10:00:00+00:00")
    done = pipeline.run(RELEASE_ENGINEER, build["id"])
    assert done["status"] == "deploy_failed" and store.get("environment", "prod")["active"] == "blue"


def test_rollback_completes_within_the_five_minute_budget(store, secrets, pipeline):
    # PRD acceptance: rollback completes in under 5 minutes (timed with an injected clock).
    ticks = iter([100.0, 102.5])
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    tools.approve_release(store, SECURITY, release["id"], "ok", "2026-03-01T10:00:00+00:00")
    pipeline.run(RELEASE_ENGINEER, release["build_id"])
    record = tools.rollback(store, ON_CALL, 300.0, lambda: next(ticks))
    assert record["within_budget"] is True and record["seconds"] == 2.5
    assert store.get("environment", "prod")["active"] == "blue"
    assert store.get("release", release["id"])["status"] == "rolled_back"


def test_rollback_over_budget_is_reported(store, secrets, pipeline):
    ticks = iter([0.0, 400.0])
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    tools.approve_release(store, SECURITY, release["id"], "ok", "2026-03-01T10:00:00+00:00")
    pipeline.run(RELEASE_ENGINEER, release["build_id"])
    assert tools.rollback(store, ON_CALL, 300.0, lambda: next(ticks))["within_budget"] is False


def test_rollback_needs_on_call_or_release_engineer(store):
    with pytest.raises(ToolError) as err:
        tools.rollback(store, SECURITY, 300.0, lambda: 0.0)
    assert err.value.code == "forbidden"


def test_rollback_without_a_previous_release_conflicts(store):
    with pytest.raises(ToolError) as err:
        tools.rollback(store, ON_CALL, 300.0, lambda: 0.0)
    assert err.value.code == "conflict"


def test_unknown_build_is_not_found(store, pipeline):
    with pytest.raises(ToolError) as err:
        pipeline.run(RELEASE_ENGINEER, "missing")
    assert err.value.code == "not_found"


def test_release_note_is_generated(store, secrets, pipeline):
    release = pipeline.run(RELEASE_ENGINEER, new_build(store, secrets)["id"])
    assert release["note"].startswith("Release ") and "awaiting_approval" in release["note"]


def test_image_digest_is_deterministic():
    assert tools.image_digest(good_manifest()) == tools.image_digest(good_manifest())
    assert tools.image_digest(good_manifest()) != tools.image_digest(good_manifest(version="1.2.4"))

"""Pipeline tools: build, scan, policy and contract checks, approval, blue/green deploy and rollback.

Every step is deterministic code. No model decides a release. Scope comes from the verified principal
(X-Principal-Id): release engineers run the pipeline, security reviewers approve, on-call rolls back.
Secrets are read through a provider and redacted from every log line before it is stored.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from typing import Any, Protocol

from app.store import Store

ROLE_RELEASE = "release_engineer"
ROLE_SECURITY = "security_reviewer"
ROLE_ONCALL = "on_call"
ALL_ROLES = {ROLE_RELEASE, ROLE_SECURITY, ROLE_ONCALL}
SEVERITY_ORDER = ("low", "medium", "high", "critical")
BLOCKING = {"high", "critical"}
SLOTS = ("blue", "green")
SEMVER_RE = re.compile(r"\d+\.\d+\.\d+")
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(password|secret|token)\s*[=:]\s*\S+"),
]
REDACTED = "[REDACTED]"


class ToolError(Exception):
    """A refused or failed action. `code` maps to an HTTP status in the API."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class Scanner(Protocol):
    name: str

    def scan(self, packages: list[dict[str, str]]) -> list[dict[str, str]]: ...


class OfflineScanner:
    """Checks packages against a synthetic advisory table. Real CVE data is not used."""

    name = "offline-advisories-v1"

    def __init__(self, advisories: dict[tuple[str, str], tuple[str, str]]) -> None:
        self._advisories = advisories

    def scan(self, packages: list[dict[str, str]]) -> list[dict[str, str]]:
        findings = []
        for pkg in packages:
            hit = self._advisories.get((pkg["name"], pkg["version"]))
            if hit:
                findings.append({"package": pkg["name"], "version": pkg["version"],
                                 "advisory": hit[0], "severity": hit[1]})
        return findings


class InspectorScanner:  # pragma: no cover (needs AWS credentials; not used in tests)
    """Amazon Inspector container scanning. Kept behind the Scanner interface."""

    name = "amazon-inspector"

    def __init__(self, region: str) -> None:
        import boto3

        self._client = boto3.client("inspector2", region_name=region)

    def scan(self, packages: list[dict[str, str]]) -> list[dict[str, str]]:
        raise NotImplementedError("Inspector findings are read per image; wire the image digest first")


class SecretProvider(Protocol):
    def get(self, name: str) -> str: ...


class OfflineSecrets:
    """Synthetic secrets for the demo. Values are not real credentials."""

    def __init__(self, values: dict[str, str]) -> None:
        self._values = values

    def get(self, name: str) -> str:
        return self._values[name]


class SecretsManagerProvider:  # pragma: no cover (needs AWS credentials; not used in tests)
    def __init__(self, region: str) -> None:
        import boto3

        self._client = boto3.client("secretsmanager", region_name=region)

    def get(self, name: str) -> str:
        return self._client.get_secret_value(SecretId=name)["SecretString"]


def require_role(store: Store, principal_id: str | None, roles: set[str]) -> dict[str, Any]:
    """Deny by default: unknown principals and principals without one of `roles` are refused."""
    if not principal_id:
        raise ToolError("unauthenticated", "principal header is required")
    staff = store.get("staff", principal_id)
    if staff is None or staff["role"] not in roles:
        raise ToolError("forbidden", "principal is not allowed to perform this action")
    return staff


def redact(text: str, secret_values: list[str]) -> str:
    for value in secret_values:
        if value:
            text = text.replace(value, REDACTED)
    for pattern in SECRET_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def image_digest(manifest: dict[str, Any]) -> str:
    canonical = json.dumps({k: v for k, v in manifest.items() if k != "image_ref"}, sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def create_build(store: Store, principal_id: str | None, manifest: dict[str, Any], test_report: dict[str, Any],
                 secrets: SecretProvider, commit: str) -> dict[str, Any]:
    require_role(store, principal_id, {ROLE_RELEASE})
    digest = image_digest(manifest)
    manifest = {**manifest, "image_ref": f"registry.example.test/{manifest['service']}@sha256:{digest}"}
    db_password = secrets.get("DB_PASSWORD")
    raw_log = [
        "build started",
        "fetched secret DB_PASSWORD for test stage",
        f"debug env RELEASE_TOKEN={db_password}",     # simulated leak: must be redacted before storage
        f"pushed {manifest['image_ref']}",
    ]
    log = [redact(line, [db_password]) for line in raw_log]
    return store.put("build", {
        "commit": commit, "service": manifest["service"], "version": manifest["version"], "digest": digest,
        "manifest": manifest, "test_report": test_report, "log": log, "created_by": principal_id,
    })


def get_build(store: Store, build_id: str) -> dict[str, Any]:
    build = store.get("build", build_id)
    if build is None:
        raise ToolError("not_found", "build not found")
    return build


def policy_checks(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Security policy tests on the release manifest. Each check is a named rule."""
    ingress_ok = all(rule["cidr"] != "0.0.0.0/0" for rule in manifest.get("ingress", []))
    checks = {
        "image_pinned_by_digest": "@sha256:" in manifest.get("image_ref", ""),
        "no_wildcard_iam": "*" not in manifest.get("iam_actions", []),
        "encryption_at_rest": manifest.get("encryption") is True,
        "no_public_ingress": ingress_ok,
        "health_endpoint": manifest.get("health_path") == "/health/live",
        "semantic_version": bool(SEMVER_RE.fullmatch(manifest.get("version", ""))),
        "no_secret_in_manifest": not any(p.search(json.dumps(manifest)) for p in SECRET_PATTERNS),
    }
    return [{"check": name, "passed": ok} for name, ok in checks.items()]


def contract_checks(build: dict[str, Any]) -> list[dict[str, Any]]:
    report = build["test_report"]
    return [
        {"check": "unit_tests_pass", "passed": report.get("unit_failed", 1) == 0 and report.get("unit_passed", 0) > 0},
        {"check": "contract_tests_pass", "passed": report.get("contract_passed") is True},
        {"check": "contract_paths_declared", "passed": bool(build["manifest"].get("contract_paths"))},
    ]


def scan_build(scanner: Scanner, build: dict[str, Any]) -> dict[str, Any]:
    findings = scanner.scan(build["manifest"].get("packages", []))
    blocking = [f for f in findings if f["severity"] in BLOCKING]
    return {"scanner": scanner.name, "findings": findings, "blocking": bool(blocking)}


def get_environment(store: Store) -> dict[str, Any]:
    env = store.get("environment", "prod")
    if env is None:
        raise ToolError("not_found", "environment not found")
    return env


def deploy_to_inactive(store: Store, env: dict[str, Any], build: dict[str, Any], release_id: str,
                       healthy: bool) -> str:
    """Blue/green: write the new image to the idle slot, check health, then switch traffic if healthy."""
    idle = SLOTS[1] if env["active"] == SLOTS[0] else SLOTS[0]
    live = env["active"]
    env["slots"][idle] = {"image_ref": build["manifest"]["image_ref"], "version": build["version"],
                          "release_id": release_id}
    if not healthy:
        store.put("environment", env)
        return "deploy_failed"
    env["previous_slot"] = live
    env["active"] = idle
    store.put("environment", env)
    return "deployed"


def rollback(store: Store, principal_id: str | None, budget_seconds: float,
             clock: Callable[[], float]) -> dict[str, Any]:
    """One step back to the previous slot. Timed against the rollback budget."""
    require_role(store, principal_id, {ROLE_ONCALL, ROLE_RELEASE})
    env = get_environment(store)
    target = env.get("previous_slot")
    if not target or target == env["active"]:
        raise ToolError("conflict", "there is no previous release to roll back to")
    started = clock()
    from_release = env["slots"][env["active"]]["release_id"]
    env["active"] = target
    env["previous_slot"] = None
    store.put("environment", env)
    if from_release:
        release = store.get("release", from_release)
        if release:
            release["status"] = "rolled_back"
            store.put("release", release)
    seconds = round(clock() - started, 3)
    record = {"from_release": from_release, "active_slot": target, "seconds": seconds,
              "within_budget": seconds < budget_seconds, "by": principal_id}
    store.put("event", {"action": "rollback", **record})
    return record


def approve_release(store: Store, principal_id: str | None, release_id: str, note: str,
                    now_iso: str) -> dict[str, Any]:
    """Security review. Only a reviewer may approve, never the release engineer who ran the pipeline."""
    require_role(store, principal_id, {ROLE_SECURITY})
    release = store.get("release", release_id)
    if release is None:
        raise ToolError("not_found", "release not found")
    if release["status"] != "awaiting_approval":
        raise ToolError("conflict", f"release is {release['status']}; only a release awaiting approval can be approved")
    if principal_id == release.get("run_by"):
        raise ToolError("forbidden", "the person who ran the release cannot approve it")
    release.update(approver=principal_id, approved_at=now_iso, approval_note=note.strip()[:300])
    return store.put("release", release)

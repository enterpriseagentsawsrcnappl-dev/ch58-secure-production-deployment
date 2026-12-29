"""Release pipeline as a LangGraph workflow. No model is in this path.

scan -> (blocking finding? stop: blocked)
     -> policy and contract checks -> (any failure? stop: failed_checks)
     -> approval gate -> (no recorded approver? stop: awaiting_approval)
     -> blue/green deploy to the idle slot -> deployed | deploy_failed

Every exit writes the release status. A release reaches production only through the approval gate,
and the approver is recorded on the release.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from app import tools
from app.llm import Summarizer
from app.store import Store


class _State(TypedDict, total=False):
    release: dict[str, Any]
    build: dict[str, Any]
    route: str
    trace: list[str]


class ReleasePipeline:
    def __init__(self, store: Store, scanner: tools.Scanner, summarizer: Summarizer) -> None:
        self._store = store
        self._scanner = scanner
        self._summarizer = summarizer
        self._graph = self._build()

    def _build(self) -> Any:
        graph = StateGraph(_State)
        graph.add_node("scan", self._scan)
        graph.add_node("policy", self._policy)
        graph.add_node("approval", self._approval)
        graph.add_node("deploy", self._deploy)
        graph.set_entry_point("scan")
        graph.add_conditional_edges("scan", lambda s: s["route"], {"policy": "policy", "end": END})
        graph.add_conditional_edges("policy", lambda s: s["route"], {"approval": "approval", "end": END})
        graph.add_conditional_edges("approval", lambda s: s["route"], {"deploy": "deploy", "end": END})
        graph.add_edge("deploy", END)
        return graph.compile()

    def run(self, principal_id: str | None, build_id: str) -> dict[str, Any]:
        tools.require_role(self._store, principal_id, {tools.ROLE_RELEASE})
        build = tools.get_build(self._store, build_id)
        release = self._open_release(principal_id, build)
        out = self._graph.invoke({"release": release, "build": build, "trace": [f"build:{build_id}"]})
        release = out["release"]
        release["trace"] = out["trace"]
        release["note"] = self._summarizer.release_note(release)
        return self._store.put("release", release)

    def _open_release(self, principal_id: str | None, build: dict[str, Any]) -> dict[str, Any]:
        for existing in self._store.list("release"):
            if existing["build_id"] == build["id"] and existing["status"] == "awaiting_approval":
                return existing
        return self._store.put("release", {
            "build_id": build["id"], "service": build["service"], "version": build["version"],
            "status": "running", "findings": [], "checks": [], "approver": None, "approved_at": None,
            "run_by": principal_id, "note": None, "trace": [], "scanner": None,
        })

    def _scan(self, state: _State) -> dict[str, Any]:
        result = tools.scan_build(self._scanner, state["build"])
        release = state["release"]
        release.update(findings=result["findings"], scanner=result["scanner"])
        trace = state["trace"] + [f"scan:{len(result['findings'])}:blocking={result['blocking']}"]
        if result["blocking"]:
            release["status"] = "blocked"
            return {"release": release, "route": "end", "trace": trace}
        return {"release": release, "route": "policy", "trace": trace}

    def _policy(self, state: _State) -> dict[str, Any]:
        build = state["build"]
        checks = tools.policy_checks(build["manifest"]) + tools.contract_checks(build)
        release = state["release"]
        release["checks"] = checks
        trace = state["trace"] + [f"checks:{sum(not c['passed'] for c in checks)}_failed"]
        if any(not c["passed"] for c in checks):
            release["status"] = "failed_checks"
            return {"release": release, "route": "end", "trace": trace}
        release["status"] = "checks_passed"
        return {"release": release, "route": "approval", "trace": trace}

    def _approval(self, state: _State) -> dict[str, Any]:
        release = state["release"]
        trace = state["trace"]
        if not release.get("approver"):
            release["status"] = "awaiting_approval"
            return {"release": release, "route": "end", "trace": trace + ["approval:missing"]}
        return {"release": release, "route": "deploy", "trace": trace + [f"approval:{release['approver']}"]}

    def _deploy(self, state: _State) -> dict[str, Any]:
        release = state["release"]
        build = state["build"]
        env = tools.get_environment(self._store)
        outcome = tools.deploy_to_inactive(self._store, env, build, release["id"],
                                           healthy=build["manifest"].get("health_probe", "pass") == "pass")
        release["status"] = outcome
        release["deployed_at"] = datetime.now(UTC).isoformat() if outcome == "deployed" else None
        return {"release": release, "route": "end", "trace": state["trace"] + [f"deploy:{outcome}"]}

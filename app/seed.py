"""Demo data: staff, the production environment (blue live, green idle) and a synthetic advisory table.
No customer data and no real vulnerability identifiers: advisories are SYN-2026-* placeholders."""

from __future__ import annotations

from app.store import Store

STAFF = [
    {"id": "RE-001", "name": "Synthetic Release Engineer", "role": "release_engineer"},
    {"id": "SR-001", "name": "Synthetic Security Reviewer", "role": "security_reviewer"},
    {"id": "OC-001", "name": "Synthetic On-call Engineer", "role": "on_call"},
]

ADVISORIES = {
    ("pyyaml", "5.3"): ("SYN-2026-101", "medium"),
    ("libdemo-crypto", "1.0.1"): ("SYN-2026-007", "high"),
    ("demo-parser", "0.9.0"): ("SYN-2026-013", "critical"),
}

SEED_IMAGE = "registry.example.test/claims-status-agent@sha256:" + "0" * 64


def seed(store: Store) -> None:
    if store.list("staff"):
        return
    for person in STAFF:
        store.put("staff", person)
    store.put("environment", {
        "id": "prod", "active": "blue", "previous_slot": None,
        "slots": {
            "blue": {"image_ref": SEED_IMAGE, "version": "1.2.2", "release_id": None},
            "green": {"image_ref": None, "version": None, "release_id": None},
        },
    })

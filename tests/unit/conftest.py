import pytest

from app import tools
from app.agent import ReleasePipeline
from app.llm import OfflineSummarizer
from app.seed import ADVISORIES, seed
from app.store import MemoryStore

RELEASE_ENGINEER = "RE-001"
SECURITY = "SR-001"
ON_CALL = "OC-001"


def good_manifest(**overrides):
    manifest = {
        "service": "claims-status-agent", "version": "1.2.3", "iam_actions": ["claims:GetStatus"],
        "encryption": True, "ingress": [{"cidr": "10.0.0.0/8", "port": 443}], "health_path": "/health/live",
        "contract_paths": ["/v1/claims/status"], "packages": [{"name": "pyyaml", "version": "6.0.1"}],
        "health_probe": "pass",
    }
    manifest.update(overrides)
    return manifest


GOOD_TESTS = {"unit_passed": 42, "unit_failed": 0, "contract_passed": True}


@pytest.fixture
def store():
    s = MemoryStore()
    seed(s)
    return s


@pytest.fixture
def secrets():
    return tools.OfflineSecrets({"DB_PASSWORD": "synthetic-demo-only"})


@pytest.fixture
def pipeline(store):
    return ReleasePipeline(store, tools.OfflineScanner(ADVISORIES), OfflineSummarizer())


def new_build(store, secrets, manifest=None, tests=None, commit="a1b2c3d4"):
    return tools.create_build(store, RELEASE_ENGINEER, manifest or good_manifest(), tests or GOOD_TESTS,
                              secrets, commit)

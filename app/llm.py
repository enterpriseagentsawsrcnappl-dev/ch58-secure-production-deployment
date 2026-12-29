"""Model adapter for release notes only. No model is in the release path: the pipeline never asks a
model whether to scan, approve, deploy or roll back. OfflineSummarizer is deterministic and is what
the demo and tests use. BedrockModel is an optional adapter for the release-note text.
"""

from __future__ import annotations

from typing import Any, Protocol

from app.config import Settings


class Summarizer(Protocol):
    name: str

    def release_note(self, release: dict[str, Any]) -> str: ...


class OfflineSummarizer:
    name = "offline-notes-v1"

    def release_note(self, release: dict[str, Any]) -> str:
        return (f"Release {release['id']} of build {release['build_id']} is {release['status']}; "
                f"{len(release['findings'])} scan finding(s), approver {release.get('approver') or 'none'}.")


class BedrockSummarizer:  # pragma: no cover (needs AWS credentials; not used in tests)
    name = "bedrock"

    def __init__(self, settings: Settings) -> None:
        import boto3

        self._client = boto3.client("bedrock-runtime", region_name=settings.aws_region)
        self._model_id = settings.bedrock_model_id

    def release_note(self, release: dict[str, Any]) -> str:
        prompt = ("Write a two-sentence release note. Do not decide or change the release status.\n"
                  f"Status: {release['status']}\nFindings: {len(release['findings'])}\n"
                  f"Approver: {release.get('approver') or 'none'}")
        resp = self._client.converse(modelId=self._model_id,
                                     messages=[{"role": "user", "content": [{"text": prompt}]}],
                                     inferenceConfig={"maxTokens": 120, "temperature": 0})
        return resp["output"]["message"]["content"][0]["text"].strip()


def build_summarizer(settings: Settings) -> Summarizer:
    if settings.model_provider == "bedrock":
        return BedrockSummarizer(settings)
    return OfflineSummarizer()

"""Runtime settings, read from environment variables (12-factor)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RELEASE_", extra="ignore")

    database_url: str | None = None           # None: in-memory store (tests, local demo)
    model_provider: str = "offline"           # "offline" or "bedrock" (release notes only)
    bedrock_model_id: str = "anthropic.claude-3-5-haiku-20241022-v1:0"
    aws_region: str = "us-east-1"
    scanner: str = "offline"                  # "offline" advisory table or "inspector"
    rollback_budget_seconds: float = 300.0    # requirement: rollback completes in under 5 minutes


@lru_cache
def get_settings() -> Settings:
    return Settings()

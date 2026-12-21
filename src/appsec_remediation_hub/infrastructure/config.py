"""Runtime configuration."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ARH_", extra="ignore")

    database_url: str = "sqlite:///./.arh/appsec_hub.db"
    log_json: bool = False
    api_token: str | None = None
    sla_policy: str = "flat-severity"
    ssvc_tree_path: str | None = None

"""Alembic migration helpers."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

from appsec_remediation_hub.infrastructure.db import models as _models  # noqa: F401
from appsec_remediation_hub.infrastructure.db.base import Base, engine_for

MIGRATIONS_DIR = Path(__file__).resolve().parent


def alembic_config(database_url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    config.set_main_option("sqlalchemy.url", database_url)
    return config


def head_revision(database_url: str) -> str:
    script = ScriptDirectory.from_config(alembic_config(database_url))
    head = script.get_current_head()
    return head or ""


def current_revision(database_url: str) -> str | None:
    engine = engine_for(database_url)
    with engine.connect() as connection:
        return MigrationContext.configure(connection).get_current_revision()


def run_migrations(database_url: str) -> None:
    engine = engine_for(database_url)
    if engine.dialect.name == "sqlite" and engine.url.database:
        Path(engine.url.database).parent.mkdir(parents=True, exist_ok=True)
    table_names = set(inspect(engine).get_table_names())
    config = alembic_config(database_url)
    if table_names and "alembic_version" not in table_names:
        Base.metadata.create_all(engine)
        command.stamp(config, "head")
        return
    command.upgrade(config, "head")

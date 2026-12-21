"""SQLAlchemy base and engine helpers."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import NullPool


class Base(DeclarativeBase):
    pass


def engine_for(url: str, *, read_only: bool = False) -> Engine:
    if read_only:
        target = make_url(url)
        if (
            target.get_backend_name() == "sqlite"
            and target.database
            and target.database != ":memory:"
        ):
            # A file removed after the readiness check must not be recreated on connect.
            target = target.set(database=Path(target.database).resolve().as_uri())
            return create_engine(
                target.update_query_dict({"uri": "true", "mode": "ro"}), poolclass=NullPool
            )
    return create_engine(url, future=True)

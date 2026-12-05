"""Alembic: migration đầu tiên phải tạo đủ schema và khớp với model hiện tại."""
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import inspect, select

from server.models.base import Base
from server.models.database import create_ogk_engine
from server.models.user import User

INI = Path(__file__).resolve().parent.parent / "server" / "alembic.ini"


def _cfg(engine):
    cfg = Config(str(INI))
    cfg.attributes["url"] = str(engine.url)
    return cfg


def test_migration_upgrade_matches_models_and_downgrades(tmp_path):
    url = f"sqlite:///{(tmp_path / 'mig.db').as_posix()}"
    engine = create_ogk_engine(url)
    cfg = _cfg(engine)

    command.upgrade(cfg, "head")
    tables = set(inspect(engine).get_table_names())
    assert set(Base.metadata.tables) <= tables

    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], f"Model lệch so với migration: {diff}"

    command.downgrade(cfg, "base")
    assert set(Base.metadata.tables).isdisjoint(inspect(engine).get_table_names())


@pytest.mark.parametrize("has_pending_table", [False, True])
def test_upgrade_adopts_database_initialized_by_application(tmp_path, has_pending_table):
    engine = create_ogk_engine(f"sqlite:///{(tmp_path / 'legacy.db').as_posix()}")
    tables = [table for table in Base.metadata.sorted_tables
              if has_pending_table or table.name != "pending_commands"]
    Base.metadata.create_all(engine, tables=tables)
    with engine.begin() as conn:
        conn.execute(User.__table__.insert(), {"id": "existing-user", "email": "existing@example.com",
                                              "password_hash": "fixture"})
    assert not inspect(engine).has_table("alembic_version")

    command.upgrade(_cfg(engine), "head")

    with engine.connect() as conn:
        migration = MigrationContext.configure(conn)
        assert migration.get_current_revision() == "0004"
        assert compare_metadata(migration, Base.metadata) == []
        assert conn.scalar(select(User.email).where(User.id == "existing-user")) == "existing@example.com"
    engine.dispose()


def test_upgrade_refuses_incompatible_unversioned_schema(tmp_path):
    engine = create_ogk_engine(f"sqlite:///{(tmp_path / 'mismatch.db').as_posix()}")
    Base.metadata.create_all(engine, tables=[table for table in Base.metadata.sorted_tables
                                            if table.name != "pending_commands"])
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP INDEX idx_devices_child")

    with pytest.raises(RuntimeError, match="unexpected structure"):
        command.upgrade(_cfg(engine), "head")

    with engine.connect() as conn:
        assert MigrationContext.configure(conn).get_current_revision() is None
    assert not inspect(engine).has_table("pending_commands")
    engine.dispose()

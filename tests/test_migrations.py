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


@pytest.mark.parametrize(
    "excluded_tables",
    [
        {"account_profiles", "account_profile_details", "pending_commands"},
        {"account_profile_details", "pending_commands"},
        {"pending_commands"},
        set(),
    ],
)
def test_upgrade_adopts_database_initialized_by_application(tmp_path, excluded_tables):
    engine = create_ogk_engine(f"sqlite:///{(tmp_path / 'legacy.db').as_posix()}")
    tables = [table for table in Base.metadata.sorted_tables if table.name not in excluded_tables]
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


def _replace_table_ddl(conn, table_name: str, transform):
    ddl = conn.exec_driver_sql(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=:name",
        {"name": table_name},
    ).scalar_one()
    conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
    conn.exec_driver_sql(f"DROP TABLE {table_name}")
    conn.exec_driver_sql(transform(ddl))


@pytest.mark.parametrize(
    ("case_name", "excluded_tables", "mutator"),
    [
        (
            "missing_index",
            {"pending_commands"},
            lambda conn: conn.exec_driver_sql("DROP INDEX idx_devices_child"),
        ),
        (
            "wrong_index_uniqueness",
            {"pending_commands"},
            lambda conn: (
                conn.exec_driver_sql("DROP INDEX ix_users_email"),
                conn.exec_driver_sql("CREATE INDEX ix_users_email ON users (email)"),
            ),
        ),
        (
            "missing_unique_constraint",
            {"pending_commands"},
            lambda conn: _replace_table_ddl(conn, "policies", lambda ddl: ddl.replace("UNIQUE (child_id),", "").replace(", \n\tUNIQUE (child_id)", "")),
        ),
        (
            "wrong_fk_ondelete",
            {"pending_commands"},
            lambda conn: _replace_table_ddl(conn, "account_profiles", lambda ddl: ddl.replace(" ON DELETE CASCADE", "")),
        ),
        (
            "wrong_column_length",
            {"pending_commands"},
            lambda conn: _replace_table_ddl(conn, "account_profiles", lambda ddl: ddl.replace("VARCHAR(60)", "VARCHAR(10)")),
        ),
        (
            "wrong_column_nullable",
            {"pending_commands"},
            lambda conn: _replace_table_ddl(conn, "account_profiles", lambda ddl: ddl.replace("display_name VARCHAR(60) NOT NULL", "display_name VARCHAR(60)")),
        ),
        (
            "wrong_column_default",
            {"pending_commands"},
            lambda conn: _replace_table_ddl(conn, "account_profiles", lambda ddl: ddl.replace("avatar_color VARCHAR(12) NOT NULL", "avatar_color VARCHAR(12) DEFAULT 'amber' NOT NULL")),
        ),
        (
            "wrong_check_sqltext",
            {"pending_commands"},
            lambda conn: _replace_table_ddl(conn, "pairing_codes", lambda ddl: ddl.replace("consent_confirmed = 1", "consent_confirmed = 0")),
        ),
        (
            "extra_unexpected_table",
            {"pending_commands"},
            lambda conn: conn.exec_driver_sql("CREATE TABLE rogue_legacy_table (id INTEGER PRIMARY KEY)"),
        ),
        (
            "only_unexpected_table",
            set(Base.metadata.tables),
            lambda conn: conn.exec_driver_sql("CREATE TABLE rogue_only_table (id INTEGER PRIMARY KEY)"),
        ),
        (
            "non_contiguous_migration_tables",
            {"account_profiles", "pending_commands"},
            lambda conn: None,
        ),
    ],
)
def test_upgrade_refuses_incompatible_unversioned_schema(tmp_path, case_name, excluded_tables, mutator):
    engine = create_ogk_engine(f"sqlite:///{(tmp_path / f'{case_name}.db').as_posix()}")
    tables = [table for table in Base.metadata.sorted_tables if table.name not in excluded_tables]
    if tables:
        Base.metadata.create_all(engine, tables=tables)
    with engine.begin() as conn:
        mutator(conn)

    with pytest.raises(RuntimeError, match="Cannot adopt unversioned Echo Kiddo schema"):
        command.upgrade(_cfg(engine), "head")

    with engine.connect() as conn:
        assert MigrationContext.configure(conn).get_current_revision() is None
    assert not inspect(engine).has_table("alembic_version")
    assert not inspect(engine).has_table("pending_commands")
    engine.dispose()


def test_upgrade_rolls_back_partial_revisions_when_later_migration_fails(tmp_path, monkeypatch):
    from alembic import op

    engine = create_ogk_engine(f"sqlite:///{(tmp_path / 'atomic_rollback.db').as_posix()}")
    Base.metadata.create_all(engine, tables=[table for table in Base.metadata.sorted_tables
                                             if table.name != "pending_commands"])
    real_create_index = op.create_index

    def fail_on_0004_index(index_name, *args, **kwargs):
        if index_name == "idx_pending_commands_device_order":
            raise RuntimeError("simulated failure after creating pending_commands")
        return real_create_index(index_name, *args, **kwargs)

    monkeypatch.setattr(op, "create_index", fail_on_0004_index)

    with pytest.raises(RuntimeError, match="simulated failure after creating pending_commands"):
        command.upgrade(_cfg(engine), "head")

    with engine.connect() as conn:
        assert MigrationContext.configure(conn).get_current_revision() is None
    assert not inspect(engine).has_table("alembic_version")
    assert not inspect(engine).has_table("pending_commands")
    engine.dispose()

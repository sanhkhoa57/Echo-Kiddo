"""Strict structural verification before adopting pre-Alembic Echo Kiddo schemas."""
from __future__ import annotations

import re
from collections.abc import Iterable

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
import sqlalchemy as sa
from sqlalchemy.engine import Connection


BASE_TABLES = frozenset({
    "audit_logs",
    "children",
    "devices",
    "events",
    "pairing_codes",
    "policies",
    "revoked_sessions",
    "users",
})

VALID_LEGACY_SNAPSHOTS = (
    BASE_TABLES,
    BASE_TABLES | {"account_profiles"},
    BASE_TABLES | {"account_profiles", "account_profile_details"},
    BASE_TABLES | {"account_profiles", "account_profile_details", "pending_commands"},
)

ALL_LEGACY_TABLES = VALID_LEGACY_SNAPSHOTS[-1]


def _normalize_sql(expr: str | None) -> str:
    text = (expr or "").strip()
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    return re.sub(r"\s+", " ", text)


def _normalize_default(raw: object) -> str | None:
    if raw is None:
        return None
    return _normalize_sql(str(raw))


def validate_tables_match_metadata(bind: Connection, table_names: Iterable[str]) -> None:
    """Raise RuntimeError if any table in `table_names` diverges from `Base.metadata`."""
    from server.models import Base

    present = set(table_names)
    inspector = sa.inspect(bind)

    def include_name(name, type_, parent_names):
        return type_ != "table" or name in present

    def include_object(obj, name, type_, reflected, compare_to):
        return type_ != "table" or name in present

    migration = MigrationContext.configure(
        bind,
        opts={
            "include_name": include_name,
            "include_object": include_object,
            "compare_type": True,
            "compare_server_default": True,
        },
    )
    diffs = list(compare_metadata(migration, Base.metadata))

    for name in sorted(present):
        table = Base.metadata.tables[name]

        actual_cols = {
            col["name"]: (
                col["type"].compile(dialect=bind.dialect).upper(),
                bool(col["nullable"]),
                _normalize_default(col.get("default")),
            )
            for col in inspector.get_columns(name)
        }
        expected_cols = {
            col.name: (
                col.type.compile(dialect=bind.dialect).upper(),
                bool(col.nullable),
                _normalize_default(col.server_default.arg if col.server_default is not None else None),
            )
            for col in table.columns
        }
        if actual_cols != expected_cols:
            diffs.append(("columns", name))

        actual_pk = inspector.get_pk_constraint(name)["constrained_columns"]
        if actual_pk != list(table.primary_key.columns.keys()):
            diffs.append(("primary_key", name))

        actual_fks = {
            (
                tuple(fk["constrained_columns"]),
                fk["referred_table"],
                tuple(fk["referred_columns"]),
                (fk.get("options", {}).get("ondelete") or "").upper(),
            )
            for fk in inspector.get_foreign_keys(name)
        }
        expected_fks = {
            (
                tuple(col.name for col in fkc.columns),
                fkc.referred_table.name,
                tuple(el.column.name for el in fkc.elements),
                (fkc.ondelete or "").upper(),
            )
            for fkc in table.foreign_key_constraints
        }
        if actual_fks != expected_fks:
            diffs.append(("foreign_keys", name))

        actual_uniques = {tuple(uq["column_names"]) for uq in inspector.get_unique_constraints(name)}
        expected_uniques = {
            tuple(col.name for col in uc.columns)
            for uc in table.constraints
            if isinstance(uc, sa.UniqueConstraint)
        }
        if actual_uniques != expected_uniques:
            diffs.append(("unique_constraints", name))

        actual_indexes = {
            (idx["name"], tuple(idx["column_names"]), bool(idx["unique"]))
            for idx in inspector.get_indexes(name)
        }
        expected_indexes = {
            (idx.name, tuple(col.name for col in idx.columns), bool(idx.unique))
            for idx in table.indexes
        }
        if actual_indexes != expected_indexes:
            diffs.append(("indexes", name))

        actual_checks = {
            (chk["name"], _normalize_sql(chk.get("sqltext")))
            for chk in inspector.get_check_constraints(name)
        }
        expected_checks = {
            (
                chk.name,
                _normalize_sql(
                    str(chk.sqltext.compile(dialect=bind.dialect, compile_kwargs={"literal_binds": True}))
                ),
            )
            for chk in table.constraints
            if isinstance(chk, sa.CheckConstraint)
        }
        if actual_checks != expected_checks:
            diffs.append(("check_constraints", name))

    if diffs:
        raise RuntimeError(
            f"Cannot adopt unversioned Echo Kiddo schema, unexpected structure: {diffs!r}"
        )


def adopt_legacy_schema(bind: Connection) -> bool:
    """Accept an unversioned database only when its table set and structure match a known snapshot."""
    inspector = sa.inspect(bind)
    existing = {
        name
        for name in inspector.get_table_names()
        if name != "alembic_version" and not name.startswith("sqlite_")
    }
    if not existing:
        return False

    unexpected = sorted(existing - ALL_LEGACY_TABLES)
    if unexpected:
        raise RuntimeError(
            f"Cannot adopt unversioned Echo Kiddo schema, unexpected tables: {', '.join(unexpected)}"
        )

    missing = sorted(BASE_TABLES - existing)
    if missing:
        raise RuntimeError(
            f"Cannot adopt unversioned Echo Kiddo schema, missing tables: {', '.join(missing)}"
        )

    if existing not in VALID_LEGACY_SNAPSHOTS:
        raise RuntimeError(
            f"Cannot adopt unversioned Echo Kiddo schema, non-contiguous table set: {sorted(existing)!r}"
        )

    validate_tables_match_metadata(bind, existing)
    return True


def adopt_existing_table(bind: Connection, table_name: str) -> bool:
    """Validate an already-present table from a legacy snapshot before skipping DDL creation."""
    if not sa.inspect(bind).has_table(table_name):
        return False
    validate_tables_match_metadata(bind, {table_name})
    return True

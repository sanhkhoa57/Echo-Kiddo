"""Events and Privacy Purge Router (/api/v1/events and /api/v1/privacy)."""
from datetime import datetime, timezone, timedelta
from typing import Annotated
from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from server.models.database import get_db
from server.models.device import Device
from server.models.user import User
from server.models.event import Event
from server.models.audit_log import AuditLog
from server.schemas.event import EventBatchRequest, EventBatchResponse, format_utc_ts
from server.auth.dependencies import (
    get_current_device,
    require_parent,
    get_child_for_parent,
)
from server.services.command_hub import command_hub
from server.routers.heartbeat import LIVE_USAGE

router = APIRouter(tags=["Events & Privacy"])


def _session_dialect_name(db: Session) -> str:
    return db.get_bind().dialect.name


def build_idempotent_event_insert(dialect_name: str, rows: list[dict]):
    """Build a dialect-matched atomic ON CONFLICT DO NOTHING ... RETURNING insert."""
    if dialect_name == "sqlite":
        return (
            sqlite_insert(Event.__table__)
            .values(rows)
            .on_conflict_do_nothing(index_elements=[Event.idempotency_key])
            .returning(Event.idempotency_key)
        )
    if dialect_name == "postgresql":
        return (
            pg_insert(Event.__table__)
            .values(rows)
            .on_conflict_do_nothing(index_elements=[Event.idempotency_key])
            .returning(Event.idempotency_key)
        )
    return None


@router.post("/api/v1/events/batch", response_model=EventBatchResponse)
def ingest_events_batch(
    payload: EventBatchRequest,
    current_device: Annotated[Device, Depends(get_current_device)],
    db: Annotated[Session, Depends(get_db)],
):
    """Batch event ingestion adhering strictly to 7-field schema with idempotent deduplication."""
    unique_rows: list[dict] = []
    seen_keys: set[str] = set()
    for item in payload.events:
        if item.idempotency_key in seen_keys:
            continue
        seen_keys.add(item.idempotency_key)
        unique_rows.append(
            {
                "idempotency_key": item.idempotency_key,
                "ts": item.ts,
                "device_id": current_device.id,
                "child_id": current_device.child_id,
                "type": item.type.value,
                "subject": item.subject,
                "duration_sec": item.duration_sec,
                "policy_id": item.policy_id,
            }
        )

    statement = build_idempotent_event_insert(_session_dialect_name(db), unique_rows)
    if statement is not None:
        inserted_keys = db.connection().scalars(statement).all()
        accepted_count = len(inserted_keys)
        db.commit()
    else:
        existing_keys = set(
            db.scalars(
                select(Event.idempotency_key).where(Event.idempotency_key.in_(seen_keys))
            ).all()
        )
        accepted_count = 0
        for row in unique_rows:
            if row["idempotency_key"] in existing_keys:
                continue
            try:
                with db.begin_nested():
                    db.add(Event(**row))
                    db.flush()
                accepted_count += 1
            except IntegrityError:
                key = row["idempotency_key"]
                duplicate = db.scalar(select(Event.idempotency_key).where(Event.idempotency_key == key))
                if duplicate is None:
                    raise
        db.commit()

    return EventBatchResponse(
        accepted_count=accepted_count,
        duplicate_count=len(payload.events) - accepted_count,
        acked_keys=[item.idempotency_key for item in payload.events],
    )


@router.delete("/api/v1/privacy/children/{child_id}/events")
async def purge_child_events(
    child_id: str,
    request: Request,
    current_user: Annotated[User, Depends(require_parent)],
    db: Annotated[Session, Depends(get_db)],
):
    """Enforces 'Delete all my child's data' button (Section F3, FR-F3-04):
    Deletes all events for the child on Server and dispatches PURGE_DATA to all child devices.
    """
    child = get_child_for_parent(child_id, db, current_user)
    client_ip = request.client.host if request.client else "127.0.0.1"

    devices = db.query(Device).filter(Device.child_id == child.id, Device.token_revoked == 0).all()
    device_ids = [device.id for device in devices]
    deleted_count = 0

    def purge_server_data() -> None:
        nonlocal deleted_count
        deleted_count = db.query(Event).filter(Event.child_id == child.id).delete()
        db.add(AuditLog(
            actor_id=current_user.id,
            actor_role=current_user.role,
            child_id=child.id,
            ip_address=client_ip,
            action="PURGE_CHILD_DATA",
            old_value_json=f'{{"deleted_events_count": {deleted_count}}}',
        ))
        db.commit()
        for device_id in device_ids:
            LIVE_USAGE.pop(device_id, None)

    await command_hub.send_commands(
        device_ids, "PURGE_DATA", {"deleted_at_utc": datetime.now(timezone.utc).isoformat()},
        before_enqueue=purge_server_data,
    )

    return {
        "message": f"Đã xóa toàn bộ {deleted_count} sự kiện của trẻ trên máy chủ và đẩy lệnh xóa xuống thiết bị.",
        "deleted_count": deleted_count,
    }


def purge_events_older_than_90_days(db: Session) -> int:
    """Retention background worker: deletes events older than 90 days (FR-F3-04)."""
    cutoff = format_utc_ts(datetime.now(timezone.utc) - timedelta(days=90))
    deleted = db.query(Event).filter(Event.ts < cutoff).delete()
    if deleted > 0:
        db.commit()
    return deleted

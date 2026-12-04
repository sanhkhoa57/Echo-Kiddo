"""Audit Log Router (/api/v1/audit/{child_id}) - Transparency principle NT5."""
import json
from typing import Annotated
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.models.database import get_db
from server.models.user import User
from server.models.audit_log import AuditLog
from server.schemas.audit import AuditLogResponse
from server.auth.dependencies import (
    get_current_user,
    get_child_for_parent,
)

router = APIRouter(prefix="/api/v1/audit", tags=["Audit"])

SECRET_AUDIT_KEYS = {"code", "pairing_code", "offline_pin", "offline_pin_hash", "signature"}


def _redact_audit_json(raw: str | None) -> str | None:
    """Strips sensitive fields from audit JSON before returning to parent or child-view."""
    if not raw:
        return raw
    try:
        data = json.loads(raw)
    except ValueError:
        return raw
    if not isinstance(data, dict):
        return raw
    if not (SECRET_AUDIT_KEYS & set(data.keys())):
        return raw
    cleaned = {k: v for k, v in data.items() if k not in SECRET_AUDIT_KEYS}
    return json.dumps(cleaned, ensure_ascii=False)


@router.get("/{child_id}", response_model=list[AuditLogResponse])
def get_child_audit_logs(
    child_id: str,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Returns paginated Audit Log entries for child (accessible by both Parent and Child-View)."""
    child = get_child_for_parent(child_id, db, current_user)

    stmt = (
        select(AuditLog)
        .where(AuditLog.child_id == child.id)
        .order_by(AuditLog.ts_utc.desc())
        .offset(offset)
        .limit(limit)
    )
    logs = db.scalars(stmt).all()
    return [
        AuditLogResponse(
            id=row.id,
            actor_id=row.actor_id,
            actor_role=row.actor_role,
            child_id=row.child_id,
            ip_address=row.ip_address,
            action=row.action,
            old_value_json=_redact_audit_json(row.old_value_json),
            new_value_json=_redact_audit_json(row.new_value_json),
            ts_utc=row.ts_utc,
        )
        for row in logs
    ]

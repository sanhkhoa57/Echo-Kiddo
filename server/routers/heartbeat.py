"""Heartbeat Router (/api/v1/heartbeat)."""
import threading
from datetime import datetime, timezone
from typing import Annotated
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from server.models.database import get_db
from server.models.device import Device
from server.models.policy import Policy
from server.schemas.device import HeartbeatRequest, HeartbeatResponse
from server.auth.dependencies import get_current_device
from server.routers.reports import local_tz
from server.services.command_hub import command_hub

router = APIRouter(prefix="/api/v1/heartbeat", tags=["Heartbeat"])

# device_id -> {"used_sec": int, "bonus_sec": int, "parent_paused": bool,
#               "parent_pause_remaining_sec": int, "at_utc": str, "pause_at_utc": str}
# at_utc is when the agent measured these counters; a parent command never changes it.
LIVE_USAGE: dict[str, dict] = {}
_live_lock = threading.Lock()  # heartbeats are handled on worker threads


def apply_command_to_live_usage(device_ids: list[str], command: str, params: dict | None = None,
                                sent_at: datetime | None = None) -> None:
    """Optimistically reflects urgent parent commands in LIVE_USAGE until the next heartbeat confirms.

    Only a reading the agent took today is adjusted. Without one there is nothing to adjust:
    inventing it would show 0 minutes used, or yesterday's counters, as today's.
    sent_at: when dispatch began. A heartbeat received since then may already include the
    command, so it is left alone (the +15 minutes would be counted twice)."""
    params = params or {}
    now = datetime.now(timezone.utc)
    tz = local_tz()
    with _live_lock:
        for dev_id in device_ids:
            if command == "PURGE_DATA":
                LIVE_USAGE.pop(dev_id, None)
                continue
            entry = LIVE_USAGE.get(dev_id)
            if not entry:
                continue
            measured = datetime.fromisoformat(entry["at_utc"])
            if measured.astimezone(tz).date() != now.astimezone(tz).date():
                continue
            if sent_at is not None and measured >= sent_at:
                continue
            cur = dict(entry)
            if command == "ADD_TIME_15M":
                cur["bonus_sec"] = int(cur.get("bonus_sec", 0)) + int(params.get("bonus_seconds", 900))
            elif command == "PARENT_PAUSE_2H":
                cur["parent_pause_remaining_sec"] = int(params.get("duration_seconds", 7200))
                cur["parent_paused"] = cur["parent_pause_remaining_sec"] > 0
                cur["pause_at_utc"] = now.isoformat()
            elif command == "LOCK_NOW":
                cur["parent_paused"] = False
                cur["parent_pause_remaining_sec"] = 0
            LIVE_USAGE[dev_id] = cur


@router.post("", response_model=HeartbeatResponse)
def handle_heartbeat(
    payload: HeartbeatRequest,
    current_device: Annotated[Device, Depends(get_current_device)],
    db: Annotated[Session, Depends(get_db)],
):
    """60s Heartbeat: measures clock drift, checks policy version, and returns pending commands."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    # Calculate clock drift |agent_wall_clock_utc - server_utc|
    clock_drift_sec = 0
    try:
        agent_dt = datetime.fromisoformat(payload.local_utc.replace("Z", "+00:00"))
        if agent_dt.tzinfo is None:
            agent_dt = agent_dt.replace(tzinfo=timezone.utc)
        clock_drift_sec = int(abs((agent_dt - now).total_seconds()))
    except Exception:
        pass

    # Drop any commands the agent already executed via a previous heartbeat
    if payload.acked_command_ids:
        command_hub.ack_command_ids(current_device.id, payload.acked_command_ids, db=db)

    # Keep the agent's own screen-time counter (the authoritative F1 figure) for the dashboard.
    # In memory only: it is refreshed by the next heartbeat within 60s after a restart.
    with _live_lock:
        LIVE_USAGE[current_device.id] = {
            "used_sec": payload.used_sec,
            "bonus_sec": payload.bonus_sec,
            "parent_paused": payload.parent_paused,
            "parent_pause_remaining_sec": payload.parent_pause_remaining_sec,
            "at_utc": now_iso,
            "pause_at_utc": now_iso,
        }

    # Update device heartbeat, drift & currently applied policy version
    current_device.last_heartbeat_utc = now_iso
    current_device.last_clock_drift_sec = clock_drift_sec
    current_device.applied_policy_version = payload.policy_version
    db.commit()

    # Latest policy version
    policy = db.query(Policy).filter(Policy.child_id == current_device.child_id).first()
    latest_version = policy.version if policy else 1

    # Pending commands in queue
    pending = command_hub.get_pending_commands(current_device.id, db=db)

    return HeartbeatResponse(
        server_utc=now_iso,
        latest_policy_version=latest_version,
        pending_commands=pending,
        clock_drift_sec=clock_drift_sec,
    )

"""WebSocket Command Hub for Realtime Urgent Commands (< 5s latency)."""
import asyncio
import hmac
import hashlib
import json
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from threading import Lock
from typing import Any
from fastapi import WebSocket
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from server.models.device import Device
from server.models.pending_command import PendingCommand
from server.services.policy_service import POLICY_SECRET


MAX_PENDING_COMMANDS_PER_DEVICE = 100
WS_SEND_TIMEOUT_SEC = 4.0


class CommandQueueFull(Exception):
    """A target device has no space for another unacknowledged command."""


class CommandTargetUnavailable(Exception):
    """A target was removed or revoked before the command could be queued."""


class CommandHub:
    """Manages WebSocket connections and immediate dispatch of urgent commands."""

    def __init__(self):
        # device_id -> active WebSocket connection
        self.active_connections: dict[str, WebSocket] = {}
        # Only the live sockets are process-local. The DB holds the command queue.
        self._lock = Lock()

    async def connect(self, device_id: str, websocket: WebSocket,
                      load_pending: Callable[[], list[dict[str, Any]]]) -> None:
        await websocket.accept()
        previous: WebSocket | None = None
        with self._lock:
            previous = self.active_connections.get(device_id)
            self.active_connections[device_id] = websocket
        queued = load_pending()
        if previous is not None and previous is not websocket:
            try:
                await previous.close(code=1000)
            except Exception:
                pass
        # Flush any commands queued while the device was reconnecting
        for payload in queued:
            try:
                await asyncio.wait_for(websocket.send_json(payload), timeout=WS_SEND_TIMEOUT_SEC)
            except Exception:
                await self.disconnect(device_id, websocket)
                break

    async def disconnect(
        self,
        device_id: str,
        websocket: WebSocket | None = None,
        *,
        close_code: int = 1008,
    ) -> None:
        to_close: WebSocket | None = None
        with self._lock:
            current = self.active_connections.get(device_id)
            if current is not None and (websocket is None or current is websocket):
                del self.active_connections[device_id]
                if websocket is None:
                    to_close = current
        if to_close is not None:
            try:
                await to_close.close(code=close_code)
            except Exception:
                pass

    def is_connected(self, device_id: str) -> bool:
        with self._lock:
            return device_id in self.active_connections

    def sign_command(self, cmd_id: str, command: str, issued_at_utc: str, params: dict) -> str:
        """Computes HMAC-SHA256 signature for urgent command."""
        data = f"{cmd_id}:{command}:{issued_at_utc}:{json.dumps(params, sort_keys=True)}"
        # Signed with the device-facing key issued at enrollment (`policy_hmac_secret`),
        # so the agent can verify commands without ever holding the JWT secret.
        return hmac.new(POLICY_SECRET.encode("utf-8"), data.encode("utf-8"), hashlib.sha256).hexdigest()

    async def send_command(
        self,
        device_id: str,
        command: str,
        params: dict[str, Any] | None = None,
        *,
        db: Session,
    ) -> dict[str, Any]:
        """Dispatches an urgent command via WebSocket (latency < 5s) or queues for Heartbeat."""
        commands = await self.send_commands([device_id], command, params, db=db)
        return commands[device_id]

    async def send_commands(
        self,
        device_ids: list[str],
        command: str,
        params: dict[str, Any] | None = None,
        *,
        db: Session,
        before_enqueue: Callable[[], None] | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Accept all targets together, then deliver to their active sockets."""
        deliveries = []
        commands = {device_id: self._build_command(command, params) for device_id in device_ids}
        try:
            if commands:
                self._check_queue_capacity(db, list(commands))
            if before_enqueue is not None:
                before_enqueue()
            db.add_all(PendingCommand(device_id=device_id, command_id=payload["command_id"], payload=payload)
                       for device_id, payload in commands.items())
            db.commit()
        except Exception:
            db.rollback()
            raise

        with self._lock:
            for device_id, payload in commands.items():
                ws = self.active_connections.get(device_id)
                if ws is not None:
                    deliveries.append(self._deliver(device_id, ws, payload))

        if deliveries:
            await asyncio.gather(*deliveries)
        return commands

    @staticmethod
    def _check_queue_capacity(db: Session, device_ids: list[str]) -> None:
        active_targets = (Device.id.in_(device_ids), Device.token_revoked == 0)
        if db.get_bind().dialect.name == "sqlite":
            # SQLite serializes writers, so reserve the write transaction before counting.
            db.execute(update(Device).where(*active_targets).values(token_revoked=Device.token_revoked))
        active = db.scalars(select(Device.id).where(*active_targets).order_by(Device.id).with_for_update()).all()
        if len(active) != len(device_ids):
            raise CommandTargetUnavailable
        full = db.scalar(
            select(PendingCommand.device_id)
            .where(PendingCommand.device_id.in_(device_ids))
            .group_by(PendingCommand.device_id)
            .having(func.count() >= MAX_PENDING_COMMANDS_PER_DEVICE)
            .limit(1)
        )
        if full is not None:
            raise CommandQueueFull

    def _build_command(self, command: str, params: dict[str, Any] | None) -> dict[str, Any]:
        cmd_id = f"cmd_{uuid.uuid4().hex[:16]}"
        now_utc = datetime.now(timezone.utc).isoformat()
        params_dict = params or {}
        sig = self.sign_command(cmd_id, command, now_utc, params_dict)

        return {
            "msg_type": "URGENT_COMMAND",
            "command_id": cmd_id,
            "command": command,
            "params": params_dict,
            "issued_at_utc": now_utc,
            "signature": sig,
        }

    async def _deliver(self, device_id: str, ws: WebSocket, payload: dict[str, Any]) -> None:
        try:
            await asyncio.wait_for(ws.send_json(payload), timeout=WS_SEND_TIMEOUT_SEC)
        except Exception:
            await self.disconnect(device_id, ws)

    @staticmethod
    def ack_command_ids(device_id: str, command_ids: list[str], *, db: Session) -> int:
        """Delete only this device's acknowledgements within the caller's transaction."""
        if not command_ids:
            return 0
        result = db.connection().execute(delete(PendingCommand).where(
            PendingCommand.device_id == device_id, PendingCommand.command_id.in_(command_ids),
        ))
        return result.rowcount

    @staticmethod
    def get_pending_commands(device_id: str, *, db: Session) -> list[dict[str, Any]]:
        """Return signed pending commands in submission order."""
        return list(db.scalars(select(PendingCommand.payload).where(
            PendingCommand.device_id == device_id,
        ).order_by(PendingCommand.id)).all())


# Global Singleton Command Hub
command_hub = CommandHub()

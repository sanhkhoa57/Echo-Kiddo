"""WebSocket Command Hub for Realtime Urgent Commands (< 5s latency)."""
import asyncio
import hmac
import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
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


@dataclass
class DeviceConnection:
    websocket: WebSocket
    load_pending: Callable[[], list[dict[str, Any]] | None]
    can_deliver: Callable[[str | None], bool | None] | None = None
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    sent_ids: set[str] = field(default_factory=set)
    active: bool = True


class CommandHub:
    """Manages WebSocket connections and immediate dispatch of urgent commands."""

    def __init__(self):
        # device_id -> active WebSocket connection
        self._connections: dict[str, DeviceConnection] = {}
        # Only the live sockets are process-local. The DB holds the command queue.
        self._lock = Lock()

    async def connect(
        self,
        device_id: str,
        websocket: WebSocket,
        load_pending: Callable[[], list[dict[str, Any]] | None],
        *,
        can_deliver: Callable[[str | None], bool | None] | None = None,
    ) -> bool:
        await websocket.accept()
        connection = DeviceConnection(websocket, load_pending, can_deliver=can_deliver)
        async with connection.send_lock:
            with self._lock:
                previous = self._connections.get(device_id)
                if previous is not None:
                    previous.active = False
                self._connections[device_id] = connection
            if previous is not None and previous.websocket is not websocket:
                async with previous.send_lock:
                    await self._close(previous.websocket, 1000)
            return await self._drain_locked(device_id, connection)

    async def disconnect(
        self,
        device_id: str,
        websocket: WebSocket | None = None,
        *,
        close_code: int | None = None,
    ) -> None:
        closing_conn: DeviceConnection | None = None
        with self._lock:
            current = self._connections.get(device_id)
            if current is not None and (websocket is None or current.websocket is websocket):
                current.active = False
                del self._connections[device_id]
                if websocket is None or close_code is not None:
                    closing_conn = current
        if closing_conn is not None:
            async with closing_conn.send_lock:
                await self._close(closing_conn.websocket, close_code if close_code is not None else 1008)

    @staticmethod
    async def _close(websocket: WebSocket, code: int) -> None:
        try:
            await asyncio.wait_for(websocket.close(code=code), timeout=WS_SEND_TIMEOUT_SEC)
        except Exception:
            pass

    def is_connected(self, device_id: str) -> bool:
        with self._lock:
            return device_id in self._connections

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
            for device_id in commands:
                connection = self._connections.get(device_id)
                if connection is not None:
                    deliveries.append(self._drain_pending(device_id, connection))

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

    def _evict(self, device_id: str, connection: DeviceConnection) -> None:
        with self._lock:
            connection.active = False
            if self._connections.get(device_id) is connection:
                del self._connections[device_id]

    def _is_current(self, device_id: str, connection: DeviceConnection) -> bool:
        with self._lock:
            return connection.active and self._connections.get(device_id) is connection

    def is_active_websocket(self, device_id: str, websocket: WebSocket) -> bool:
        with self._lock:
            current = self._connections.get(device_id)
            return current is not None and current.active and current.websocket is websocket

    async def _drain_pending(self, device_id: str, connection: DeviceConnection) -> bool:
        # Initial replay and live delivery share a per-socket lock and the same DB ordering.
        async with connection.send_lock:
            return await self._drain_locked(device_id, connection)

    async def _drain_locked(self, device_id: str, connection: DeviceConnection) -> bool:
        if not self._is_current(device_id, connection):
            return False
        try:
            pending = connection.load_pending()
            if pending is None:
                self._evict(device_id, connection)
                await self._close(connection.websocket, 1008)
                return False
            connection.sent_ids.intersection_update(command["command_id"] for command in pending)
            for payload in pending:
                if not self._is_current(device_id, connection):
                    return False
                command_id = payload["command_id"]
                if command_id in connection.sent_ids:
                    continue
                if connection.can_deliver is not None:
                    allowed = connection.can_deliver(command_id)
                    if allowed is None:
                        self._evict(device_id, connection)
                        await self._close(connection.websocket, 1008)
                        return False
                    if not allowed:
                        continue
                await asyncio.wait_for(connection.websocket.send_json(payload), timeout=WS_SEND_TIMEOUT_SEC)
                connection.sent_ids.add(command_id)
            if not pending and connection.can_deliver is not None and connection.can_deliver(None) is None:
                self._evict(device_id, connection)
                await self._close(connection.websocket, 1008)
                return False
        except Exception:
            self._evict(device_id, connection)
            await self._close(connection.websocket, 1011)
            return False
        return self._is_current(device_id, connection)

    def ack_command_ids(
        self,
        device_id: str,
        command_ids: list[str],
        *,
        db: Session,
        websocket: WebSocket | None = None,
    ) -> int:
        """Delete only this active device's acknowledgements within the caller's transaction."""
        if not command_ids:
            return 0
        if websocket is not None and not self.is_active_websocket(device_id, websocket):
            return 0
        device = db.get(Device, device_id)
        if device is None or device.token_revoked:
            return 0
        result = db.connection().execute(delete(PendingCommand).where(
            PendingCommand.device_id == device_id, PendingCommand.command_id.in_(command_ids),
        ))
        return result.rowcount

    @staticmethod
    def can_deliver_command(
        device_id: str,
        command_id: str | None = None,
        *,
        db: Session,
    ) -> bool | None:
        """Return None if device is missing/revoked, False if command is no longer pending, else True."""
        device = db.get(Device, device_id)
        if device is None or device.token_revoked:
            return None
        if command_id is None:
            return True
        return (
            db.scalar(
                select(PendingCommand.id).where(
                    PendingCommand.device_id == device_id,
                    PendingCommand.command_id == command_id,
                )
            )
            is not None
        )

    @staticmethod
    def get_pending_commands(device_id: str, *, db: Session) -> list[dict[str, Any]]:
        """Return signed pending commands in submission order."""
        return list(db.scalars(select(PendingCommand.payload).where(
            PendingCommand.device_id == device_id,
        ).order_by(PendingCommand.id)).all())


# Global Singleton Command Hub
command_hub = CommandHub()

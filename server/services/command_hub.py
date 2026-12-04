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

from server.services.policy_service import POLICY_SECRET


MAX_PENDING_COMMANDS_PER_DEVICE = 100
WS_SEND_TIMEOUT_SEC = 4.0


class CommandQueueFull(Exception):
    """A target device has no space for another unacknowledged command."""


class CommandHub:
    """Manages WebSocket connections and immediate dispatch of urgent commands."""

    def __init__(self):
        # device_id -> active WebSocket connection
        self.active_connections: dict[str, WebSocket] = {}
        # device_id -> list of unacknowledged command dictionaries
        self.pending_commands: dict[str, list[dict[str, Any]]] = {}
        # Heartbeat acknowledgements arrive on worker threads. Hold the lock only for
        # synchronous work and release it before sending anything over a socket.
        self._lock = Lock()

    async def connect(self, device_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        previous: WebSocket | None = None
        with self._lock:
            previous = self.active_connections.get(device_id)
            self.active_connections[device_id] = websocket
            queued = list(self.pending_commands.setdefault(device_id, []))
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
        clear_pending: bool = False,
    ) -> None:
        to_close: WebSocket | None = None
        with self._lock:
            current = self.active_connections.get(device_id)
            if current is not None and (websocket is None or current is websocket):
                del self.active_connections[device_id]
                if websocket is None:
                    to_close = current
            if clear_pending:
                self.pending_commands.pop(device_id, None)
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
    ) -> dict[str, Any]:
        """Dispatches an urgent command via WebSocket (latency < 5s) or queues for Heartbeat."""
        commands = await self.send_commands([device_id], command, params)
        return commands[device_id]

    async def send_commands(
        self,
        device_ids: list[str],
        command: str,
        params: dict[str, Any] | None = None,
        *,
        before_enqueue: Callable[[], None] | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Accept all targets together, then deliver to their active sockets."""
        deliveries = []
        commands = {device_id: self._build_command(command, params) for device_id in device_ids}
        with self._lock:
            if any(len(self.pending_commands.get(device_id, ())) >= MAX_PENDING_COMMANDS_PER_DEVICE
                   for device_id in commands):
                raise CommandQueueFull
            if before_enqueue is not None:
                before_enqueue()
            for device_id, payload in commands.items():
                self.pending_commands.setdefault(device_id, []).append(payload)
                ws = self.active_connections.get(device_id)
                if ws is not None:
                    deliveries.append(self._deliver(device_id, ws, payload))

        if deliveries:
            await asyncio.gather(*deliveries)
        return commands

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

    async def handle_ack(self, device_id: str, ack_payload: dict[str, Any]) -> bool:
        """Removes acknowledged command from pending queue upon COMMAND_ACK."""
        cmd_id = ack_payload.get("command_id")
        if not cmd_id:
            return False

        self.ack_command_ids(device_id, [cmd_id])
        return True

    def ack_command_ids(self, device_id: str, command_ids: list[str]) -> int:
        """Synchronously removes heartbeat-acknowledged command IDs from the pending queue."""
        if not command_ids:
            return 0
        acked = set(command_ids)
        with self._lock:
            queue = self.pending_commands.get(device_id, [])
            remaining = [c for c in queue if c["command_id"] not in acked]
            if remaining:
                self.pending_commands[device_id] = remaining
            else:
                self.pending_commands.pop(device_id, None)
            return len(queue) - len(remaining)

    def get_pending_commands(self, device_id: str) -> list[dict[str, Any]]:
        """Returns pending commands for inclusion in 60s Heartbeat response."""
        with self._lock:
            return list(self.pending_commands.get(device_id, []))


# Global Singleton Command Hub
command_hub = CommandHub()

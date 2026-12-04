"""WebSocket Command Hub for Realtime Urgent Commands (< 5s latency)."""
import asyncio
import hmac
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any
from fastapi import WebSocket

from server.services.policy_service import POLICY_SECRET


MAX_PENDING_COMMANDS_PER_DEVICE = 100
WS_SEND_TIMEOUT_SEC = 4.0


class CommandHub:
    """Manages WebSocket connections and immediate dispatch of urgent commands."""

    def __init__(self):
        # device_id -> active WebSocket connection
        self.active_connections: dict[str, WebSocket] = {}
        # device_id -> list of unacknowledged command dictionaries
        self.pending_commands: dict[str, list[dict[str, Any]]] = {}
        self._lock: asyncio.Lock | None = None

    @property
    def lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def connect(self, device_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        previous: WebSocket | None = None
        async with self.lock:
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
        async with self.lock:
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
        cmd_id = f"cmd_{uuid.uuid4().hex[:16]}"
        now_utc = datetime.now(timezone.utc).isoformat()
        params_dict = params or {}
        sig = self.sign_command(cmd_id, command, now_utc, params_dict)

        payload = {
            "msg_type": "URGENT_COMMAND",
            "command_id": cmd_id,
            "command": command,
            "params": params_dict,
            "issued_at_utc": now_utc,
            "signature": sig,
        }

        async with self.lock:
            queue = self.pending_commands.setdefault(device_id, [])
            queue.append(payload)
            if len(queue) > MAX_PENDING_COMMANDS_PER_DEVICE:
                del queue[:-MAX_PENDING_COMMANDS_PER_DEVICE]
            ws = self.active_connections.get(device_id)

        # Network I/O runs OUTSIDE self.lock so a stalled socket never blocks other devices
        if ws is not None:
            try:
                await asyncio.wait_for(ws.send_json(payload), timeout=WS_SEND_TIMEOUT_SEC)
            except Exception:
                await self.disconnect(device_id, ws)

        return payload

    async def handle_ack(self, device_id: str, ack_payload: dict[str, Any]) -> bool:
        """Removes acknowledged command from pending queue upon COMMAND_ACK."""
        cmd_id = ack_payload.get("command_id")
        if not cmd_id:
            return False

        async with self.lock:
            queue = self.pending_commands.get(device_id, [])
            self.pending_commands[device_id] = [c for c in queue if c["command_id"] != cmd_id]
        return True

    def ack_command_ids(self, device_id: str, command_ids: list[str]) -> int:
        """Synchronously removes heartbeat-acknowledged command IDs from the pending queue."""
        if not command_ids:
            return 0
        acked = set(command_ids)
        queue = self.pending_commands.get(device_id)
        if not queue:
            return 0
        before = len(queue)
        self.pending_commands[device_id] = [c for c in queue if c["command_id"] not in acked]
        return before - len(self.pending_commands[device_id])

    def get_pending_commands(self, device_id: str) -> list[dict[str, Any]]:
        """Returns pending commands for inclusion in 60s Heartbeat response."""
        return list(self.pending_commands.get(device_id, []))


# Global Singleton Command Hub
command_hub = CommandHub()

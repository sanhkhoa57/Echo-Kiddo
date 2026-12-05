"""WebSocket Realtime Router (/ws/agent/{device_id})."""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from server.models.database import SessionLocal
from server.models.device import Device
from server.auth.security import decode_jwt_token
from server.services.command_hub import command_hub

router = APIRouter(tags=["WebSocket"])


def _lookup_active_device(device_id: str) -> bool:
    """Short-lived DB lookup so WebSocket connections never hold a pooled session open."""
    with SessionLocal() as db:
        device = db.get(Device, device_id)
        return bool(device and not device.token_revoked)


@router.websocket("/ws/agent/{device_id}")
async def agent_websocket_endpoint(
    websocket: WebSocket,
    device_id: str,
):
    """Realtime WebSocket endpoint for instant (< 5s) command dispatch and acknowledgements."""
    # 1. Authenticate WebSocket connection
    # Read token from headers or query param 'token'
    token = websocket.query_params.get("token")
    if not token:
        # Check authorization header
        auth_hdr = websocket.headers.get("authorization", "")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr.split(" ", 1)[1]

    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    try:
        payload = decode_jwt_token(token)
        token_sub = payload.get("sub")
        token_type = payload.get("type")
        if token_sub != device_id or token_type != "device_access":
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
    except Exception:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Verify device status in DB using a short-lived session (released before WS loop)
    if not _lookup_active_device(device_id):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    def load_pending() -> list[dict] | None:
        with SessionLocal() as db:
            device = db.get(Device, device_id)
            if device is None or device.token_revoked:
                return None
            return command_hub.get_pending_commands(device_id, db=db)

    def can_deliver(command_id: str | None = None) -> bool | None:
        with SessionLocal() as db:
            return command_hub.can_deliver_command(device_id, command_id, db=db)

    try:
        # Register the socket, then replay pending commands from a short-lived DB session.
        if not await command_hub.connect(device_id, websocket, load_pending, can_deliver=can_deliver):
            return
        while True:
            msg = await websocket.receive_json()
            if not command_hub.is_active_websocket(device_id, websocket):
                return
            command_id = msg.get("command_id")
            if msg.get("msg_type") == "COMMAND_ACK" and isinstance(command_id, str):
                with SessionLocal() as db:
                    device = db.get(Device, device_id)
                    if device is None or device.token_revoked:
                        await command_hub.disconnect(device_id, websocket, close_code=status.WS_1008_POLICY_VIOLATION)
                        return
                    if command_hub.ack_command_ids(device_id, [command_id], db=db, websocket=websocket):
                        if command_hub.is_active_websocket(device_id, websocket):
                            db.commit()
                        else:
                            db.rollback()
                            return
    except WebSocketDisconnect:
        await command_hub.disconnect(device_id, websocket)
    except Exception:
        await command_hub.disconnect(device_id, websocket)

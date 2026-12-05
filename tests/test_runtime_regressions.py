"""Regression tests for Windows runtime bugs:
1. Windows ProactorEventLoop UDP DNS proxy death after WSAECONNRESET (ICMP Port Unreachable)
2. AppController killing EchoKiddo.exe / itself on lock (leaving DNS stuck on 127.0.0.1)
3. Tray icon fallback when echo-kiddo-tray.png is missing in frozen builds
4. SessionAgentLauncher direct spawn when already running inside interactive Session 1+
5. LOCK_NOW cancelling parent_pause and invoking on_lock_now_callback; UNLOCK lifting schedule/quota locks
6. CommandHub connect flushing pending commands and safe disconnect (not evicting newer WS)
7. Heartbeat updating Device.applied_policy_version and POST /api/v1/commands reporting realtime status
8. NetworkDnsGuard ignoring empty cached snapshots
9. app_launcher safe PowerShell quoting
"""
import asyncio
import json
import os
import socket
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import AsyncMock, MagicMock

import psutil
import pytest
from dnslib import DNSRecord, RCODE
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from agent.core import app_controller as ac
from agent.core.agent_db import AgentDatabase
from agent.core.app_controller import AppController, WHITELISTED_SYSTEM_EXES
from agent.core.screen_time import ScreenTimeManager
from agent.dns.dns_proxy import DnsProxyServer, _DnsDatagramProtocol
from agent.dns.domain_engine import DomainPolicyEngine
from agent.platform.network_guard import NetworkDnsGuard
from agent.service import session_launcher as sl
from agent.sync.server_client import AgentServerClient
from agent.ui import tray_app
from agent.app_launcher import _ps_single_quote
from server.main import app
from server.models.base import Base
from server.models.child import Child
from server.models.database import create_ogk_engine, get_db
from server.models.device import Device
from server.models.user import User
from server.services.command_hub import CommandHub, CommandQueueFull, command_hub


class _FakeProc:
    def __init__(self, pid, name, exe=""):
        self.pid = pid
        self.info = {"pid": pid, "name": name, "exe": exe}

    def terminate(self):
        pass

    def wait(self, timeout=None):
        pass

    def kill(self):
        pass


@pytest.mark.asyncio
async def test_dns_proxy_survives_udp_client_port_unreachable():
    """Closing a UDP client before the reply must never kill the proxy UDP reader on Windows."""
    engine = DomainPolicyEngine()
    engine.load_policy([{"domain": "blocked.test", "category": "inappropriate", "action": "block"}])
    srv = DnsProxyServer(engine=engine, host="127.0.0.1", port=53592, listen_ipv6=False)
    assert await srv.start() is True
    try:
        q = DNSRecord.question("blocked.test", "A").pack()
        # Trigger ICMP Port Unreachable (WSAECONNRESET on Windows)
        s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s1.sendto(q, ("127.0.0.1", 53592))
        s1.close()
        await asyncio.sleep(0.1)

        # Follow-up UDP query must still be answered immediately
        def _query():
            s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s2.settimeout(1.5)
            try:
                s2.sendto(q, ("127.0.0.1", 53592))
                return s2.recvfrom(4096)[0]
            finally:
                s2.close()

        raw = await asyncio.get_running_loop().run_in_executor(None, _query)
        resp = DNSRecord.parse(raw)
        assert resp.header.rcode == RCODE.NOERROR
        assert str(resp.rr[0].rdata) == "0.0.0.0"
    finally:
        srv.stop()


def test_datagram_protocol_rearms_stalled_proactor_transport():
    rearmed = []

    class _MockProactorTransport:
        _closing = False
        _read_fut = None

        def _loop_reading(self):
            rearmed.append(True)

    proto = _DnsDatagramProtocol(MagicMock())
    proto.connection_made(_MockProactorTransport())
    proto.error_received(ConnectionResetError(10054, "ICMP unreachable"))
    assert rearmed == [True]


def test_app_controller_never_kills_echokiddo_or_self_when_locked(monkeypatch):
    assert "echokiddo.exe" in WHITELISTED_SYSTEM_EXES
    assert "echokiddosetup.exe" in WHITELISTED_SYSTEM_EXES

    monkeypatch.setattr(ac, "get_process_session_id", lambda pid: 1)
    procs = [
        _FakeProc(os.getpid(), "custom_agent_name.exe"),
        _FakeProc(9001, "EchoKiddo.exe"),
        _FakeProc(9002, "EchoKiddoSetup.exe"),
        _FakeProc(9003, "game_app.exe"),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs: procs)
    controller = AppController()
    violations = controller.scan_and_enforce(app_rules=[], is_locked=True, dry_run=True)
    assert [v["name"] for v in violations] == ["game_app.exe"]


def test_tray_icon_active_falls_back_when_png_missing(monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: False)
    img = tray_app.create_tray_icon_image("active")
    assert img.size == (64, 64)
    assert img.mode == "RGBA"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows WTS API")
@pytest.mark.parametrize("session_flags,locked", [(1, False), (0, True)])
def test_workstation_lock_uses_session_flags_on_active_desktop(monkeypatch, session_flags, locked):
    import ctypes
    import struct
    from ctypes import wintypes

    # WTSActive (connection state 0) is possible on both sides of Win+L.
    buffer = ctypes.create_string_buffer(struct.pack("<I4xIii", 1, 2, 0, session_flags))

    def query(server, session, info_class, out_buffer, out_size):
        ctypes.cast(out_buffer, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(buffer)
        ctypes.cast(out_size, ctypes.POINTER(wintypes.DWORD))[0] = ctypes.sizeof(buffer)
        return True

    api = MagicMock()
    api.WTSQuerySessionInformationW.side_effect = query
    monkeypatch.setattr(ctypes, "WinDLL", lambda *args, **kwargs: api)
    assert tray_app.is_workstation_locked() is locked
    api.WTSFreeMemory.assert_called_once()


def test_session_launcher_spawns_directly_when_already_in_interactive_session(monkeypatch):
    monkeypatch.setattr(sl, "_IS_WINDOWS", True)
    monkeypatch.setattr(sl, "_current_process_session_id", lambda: 1)

    fake_wts = MagicMock()
    fake_wts.WTSEnumerateSessions.return_value = [{"SessionId": 1, "State": 0}]
    fake_wts.WTSQueryUserToken.side_effect = AssertionError("Must not call WTSQueryUserToken in Session 1")
    monkeypatch.setattr(sl, "win32ts", fake_wts, raising=False)

    launched = []

    class _FakePopen:
        pid = 4242

        def __init__(self, cmd, **kw):
            launched.append(cmd)

    monkeypatch.setattr(sl.subprocess, "Popen", _FakePopen)

    launcher = sl.SessionAgentLauncher(tray_script_or_exe_path="tray_app.py")
    assert launcher._launch_into_active_session() is True
    assert len(launched) == 1
    assert launcher.awaiting_ready_since is not None


@pytest.mark.asyncio
async def test_lock_now_overrides_parent_pause_and_unlock_lifts_schedule_and_quota():
    mgr = ScreenTimeManager()
    lock_cb_called = []
    client = AgentServerClient(
        server_url="http://127.0.0.1:8000",
        device_id="d1",
        child_id="c1",
        screen_time_mgr=mgr,
        on_lock_now_callback=lambda: lock_cb_called.append(True),
    )

    # 1. LOCK_NOW must cancel an active parent pause and trigger callback
    mgr.activate_parent_pause(7200)
    assert mgr.is_parent_paused() is True
    await client._execute_command({"command_id": "c1", "command": "LOCK_NOW", "params": {}})
    assert mgr.is_parent_paused() is False
    assert mgr.manual_lock_active is True
    assert lock_cb_called == [True]
    assert mgr.evaluate_lock_status({})[:2] == (True, "MANUAL_LOCK")

    # 2. UNLOCK during all-blocked schedule opens temporary window so device actually unlocks
    client.active_policy = {
        "schedule_matrix_7x48": "0" * 336,
        "daily_limit_weekday_min": 120,
        "daily_limit_weekend_min": 120,
    }
    await client._execute_command({"command_id": "c2", "command": "UNLOCK", "params": {}})
    assert mgr.manual_lock_active is False
    assert mgr.evaluate_lock_status(client.active_policy)[0] is False

    # 3. UNLOCK when daily quota is exhausted grants bonus time so device actually unlocks
    mgr.cancel_parent_pause()
    client.active_policy = {
        "schedule_matrix_7x48": "1" * 336,
        "daily_limit_weekday_min": 60,
        "daily_limit_weekend_min": 60,
    }
    mgr.used_total_sec = 4000
    mgr.grace_period_start_monotonic = 0.0  # grace expired
    assert mgr.evaluate_lock_status(client.active_policy)[:2] == (True, "DAILY_LIMIT_REACHED")
    await client._execute_command({"command_id": "c3", "command": "UNLOCK", "params": {}})
    assert mgr.evaluate_lock_status(client.active_policy)[0] is False


@pytest.mark.asyncio
async def test_public_https_agent_receives_and_acknowledges_lock(tmp_path, monkeypatch, command_sessions):
    import ssl
    import websockets
    from scripts import setup_lab
    from server.services.policy_service import POLICY_SECRET

    monkeypatch.setattr(setup_lab, "CERTS_DIR", tmp_path / "certs")
    monkeypatch.setattr(setup_lab, "get_lan_ip", lambda: "127.0.0.1")
    crt, key, _ = setup_lab.generate_self_signed_cert()
    # Trust the test endpoint like a public tunnel, through the default TLS context.
    monkeypatch.setenv("SSL_CERT_FILE", str(crt))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.delenv("OGK_CA_CERT", raising=False)
    monkeypatch.delenv("OGK_PINNED_CERT_FINGERPRINT", raising=False)
    monkeypatch.delenv("OGK_INSECURE_TLS", raising=False)
    monkeypatch.setattr(AgentServerClient, "_ca_bundle", lambda self: None)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(crt, key)
    with command_sessions("test-device")() as db:
        envelope = await CommandHub().send_command("test-device", "LOCK_NOW", db=db)
    acknowledgments = []
    lock = MagicMock()

    async def server(ws):
        await ws.send(json.dumps(envelope))
        acknowledgments.append(json.loads(await ws.recv()))
        client._running = False

    async with websockets.serve(server, "127.0.0.1", 0, ssl=tls) as listener:
        port = listener.sockets[0].getsockname()[1]
        client = AgentServerClient(f"https://127.0.0.1:{port}", device_id="test-device",
                                   access_token="test-token", device_secret=POLICY_SECRET,
                                   on_lock_now_callback=lock)
        client._running = True
        await asyncio.wait_for(client.run_websocket_loop(), timeout=10)
    lock.assert_called_once_with()
    assert acknowledgments[0]["command_id"] == envelope["command_id"]
    assert acknowledgments[0]["status"] == "EXECUTED"


@pytest.mark.asyncio
async def test_command_hub_flushes_pending_on_connect_and_guards_disconnect(command_sessions):
    hub = CommandHub()
    sent_ws1 = []
    sent_ws2 = []

    class _WS:
        def __init__(self, bucket):
            self.bucket = bucket

        async def accept(self):
            pass

        async def send_json(self, payload):
            self.bucket.append(payload)

    # Queue command while offline
    sessions = command_sessions("dev-1")

    def load_pending():
        with sessions() as db:
            return hub.get_pending_commands("dev-1", db=db)

    with sessions() as db:
        queued = await hub.send_command("dev-1", "LOCK_NOW", db=db)
    ws1 = _WS(sent_ws1)
    await hub.connect("dev-1", ws1, load_pending)
    assert len(sent_ws1) == 1 and sent_ws1[0]["command_id"] == queued["command_id"]

    # Reconnect with ws2 before ws1 finishes disconnecting
    ws2 = _WS(sent_ws2)
    await hub.connect("dev-1", ws2, load_pending)
    await hub.disconnect("dev-1", ws1)
    assert hub.is_connected("dev-1") is True
    with sessions() as db:
        latest = await hub.send_command("dev-1", "UNLOCK", db=db)
    assert sent_ws1 == [queued]
    assert sent_ws2 == [queued, latest]


@pytest.mark.asyncio
async def test_reconnect_delivers_pending_commands_before_live_commands(command_sessions):
    device_id = "reconnecting"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    started_replay = asyncio.Event()
    release_replay = asyncio.Event()
    enqueuing_live = asyncio.Event()
    delivered = []

    with sessions() as db:
        old = await hub.send_command(device_id, "LOCK_NOW", db=db)

    def load_pending():
        with sessions() as db:
            return hub.get_pending_commands(device_id, db=db)

    async def send(payload):
        if payload["command_id"] == old["command_id"]:
            started_replay.set()
            await release_replay.wait()
        delivered.append(payload["command"])

    websocket = AsyncMock()
    websocket.send_json.side_effect = send

    async def submit_live():
        with sessions() as db:
            await hub.send_commands([device_id], "UNLOCK", db=db, before_enqueue=enqueuing_live.set)

    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(hub.connect(device_id, websocket, load_pending))
        await asyncio.wait_for(started_replay.wait(), timeout=2)
        tasks.create_task(submit_live())
        await asyncio.wait_for(enqueuing_live.wait(), timeout=2)
        assert [command["command"] for command in load_pending()] == ["LOCK_NOW", "UNLOCK"]
        release_replay.set()

    assert delivered == ["LOCK_NOW", "UNLOCK"]


@pytest.mark.asyncio
async def test_reconnect_waits_for_previous_socket_in_flight_send_before_replaying(command_sessions):
    device_id = "reconnect-handover"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    old_send_started = asyncio.Event()
    release_old_send = asyncio.Event()
    events = []

    def load_pending():
        with sessions() as db:
            return hub.get_pending_commands(device_id, db=db)

    ws_old = AsyncMock()
    ws_new = AsyncMock()

    async def old_send(payload):
        events.append(("old_send_start", payload["command"]))
        old_send_started.set()
        await release_old_send.wait()
        events.append(("old_send_end", payload["command"]))

    async def old_close(code=1000):
        events.append(("old_close", code))

    async def new_send(payload):
        events.append(("new_send", payload["command"]))

    ws_old.send_json.side_effect = old_send
    ws_old.close.side_effect = old_close
    ws_new.send_json.side_effect = new_send

    await hub.connect(device_id, ws_old, load_pending)

    async def dispatch_first():
        with sessions() as db:
            await hub.send_command(device_id, "LOCK_NOW", db=db)

    dispatch_task = asyncio.create_task(dispatch_first())
    await asyncio.wait_for(old_send_started.wait(), timeout=2)

    reconnect_task = asyncio.create_task(hub.connect(device_id, ws_new, load_pending))
    await asyncio.sleep(0.05)

    # Neither ws_old.close nor ws_new replay may overlap ws_old's in-flight send_json
    assert events == [("old_send_start", "LOCK_NOW")]

    release_old_send.set()
    await asyncio.gather(dispatch_task, reconnect_task)

    assert events == [
        ("old_send_start", "LOCK_NOW"),
        ("old_send_end", "LOCK_NOW"),
        ("old_close", 1000),
        ("new_send", "LOCK_NOW"),
    ]


@pytest.mark.asyncio
async def test_stale_websocket_ack_does_not_delete_pending_command_after_reconnect(command_sessions, monkeypatch):
    from fastapi import WebSocketDisconnect
    from server.routers import ws as ws_router

    device_id = "stale-ack-device"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    with sessions() as db:
        queued = await hub.send_command(device_id, "LOCK_NOW", db=db)

    monkeypatch.setattr(ws_router, "SessionLocal", sessions)
    monkeypatch.setattr(ws_router, "command_hub", hub)
    monkeypatch.setattr(ws_router, "decode_jwt_token", lambda _: {"sub": device_id, "type": "device_access"})

    old_waiting_recv = asyncio.Event()
    new_waiting_recv = asyncio.Event()
    old_inbox: asyncio.Queue = asyncio.Queue()
    new_inbox: asyncio.Queue = asyncio.Queue()

    def _make_socket(waiting_event: asyncio.Event, inbox: asyncio.Queue) -> AsyncMock:
        sock = AsyncMock()
        sock.query_params = {}
        sock.headers = {"authorization": "Bearer fixture"}

        async def recv():
            waiting_event.set()
            item = await inbox.get()
            if isinstance(item, Exception):
                raise item
            return item

        sock.receive_json.side_effect = recv
        return sock

    ws_old = _make_socket(old_waiting_recv, old_inbox)
    ws_new = _make_socket(new_waiting_recv, new_inbox)

    old_task = asyncio.create_task(ws_router.agent_websocket_endpoint(ws_old, device_id))
    await asyncio.wait_for(old_waiting_recv.wait(), timeout=2)

    new_task = asyncio.create_task(ws_router.agent_websocket_endpoint(ws_new, device_id))
    await asyncio.wait_for(new_waiting_recv.wait(), timeout=2)
    ws_old.close.assert_awaited_once_with(code=1000)

    # Stale socket stays open momentarily and delivers an ACK: must NOT remove the command
    await old_inbox.put({"msg_type": "COMMAND_ACK", "command_id": queued["command_id"]})
    await old_inbox.put(WebSocketDisconnect(code=1000))
    await asyncio.wait_for(old_task, timeout=2)

    with sessions() as db:
        assert hub.get_pending_commands(device_id, db=db) == [queued]

    # Active socket delivers the ACK: now the command IS removed
    await new_inbox.put({"msg_type": "COMMAND_ACK", "command_id": queued["command_id"]})
    await new_inbox.put(WebSocketDisconnect(code=1000))
    await asyncio.wait_for(new_task, timeout=2)

    with sessions() as db:
        assert hub.get_pending_commands(device_id, db=db) == []


@pytest.mark.asyncio
async def test_websocket_rechecks_device_revoked_during_registration(command_sessions, monkeypatch):
    from server.routers import ws as ws_router

    device_id = "revoked-during-registration"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    with sessions() as db:
        await hub.send_command(device_id, "LOCK_NOW", db=db)
    monkeypatch.setattr(ws_router, "SessionLocal", sessions)
    monkeypatch.setattr(ws_router, "command_hub", hub)
    monkeypatch.setattr(ws_router, "decode_jwt_token", lambda _: {"sub": device_id, "type": "device_access"})

    async def register_after_revoke():
        with sessions.begin() as db:
            db.get(Device, device_id).token_revoked = 1
        await hub.disconnect(device_id, close_code=1008)

    socket = AsyncMock()
    socket.query_params = {}
    socket.headers = {"authorization": "Bearer fixture"}
    socket.accept.side_effect = register_after_revoke

    await ws_router.agent_websocket_endpoint(socket, device_id)

    socket.close.assert_awaited_once_with(code=1008)
    socket.send_json.assert_not_awaited()
    socket.receive_json.assert_not_awaited()
    assert not hub.is_connected(device_id)


@pytest.mark.asyncio
async def test_websocket_drops_loaded_queue_when_revoked_after_load_pending(command_sessions, monkeypatch):
    from fastapi import WebSocketDisconnect
    from threading import Event as ThreadEvent
    from sqlalchemy import delete
    from server.models.pending_command import PendingCommand
    from server.routers import ws as ws_router

    device_id = "revoked-after-load-pending"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    with sessions() as db:
        await hub.send_command(device_id, "LOCK_NOW", db=db)

    queue_loaded = ThreadEvent()
    release_load = ThreadEvent()
    real_get_pending = hub.get_pending_commands

    def load_then_wait(dev_id: str, *, db):
        rows = real_get_pending(dev_id, db=db)
        assert len(rows) == 1
        queue_loaded.set()
        assert release_load.wait(timeout=5)
        return rows

    monkeypatch.setattr(ws_router, "SessionLocal", sessions)
    monkeypatch.setattr(ws_router, "command_hub", hub)
    monkeypatch.setattr(ws_router, "decode_jwt_token", lambda _: {"sub": device_id, "type": "device_access"})
    monkeypatch.setattr(hub, "get_pending_commands", load_then_wait)

    socket = AsyncMock()
    socket.query_params = {}
    socket.headers = {"authorization": "Bearer fixture"}
    socket.receive_json.side_effect = WebSocketDisconnect(code=1000)

    endpoint_task = asyncio.create_task(asyncio.to_thread(asyncio.run, ws_router.agent_websocket_endpoint(socket, device_id)))
    assert await asyncio.to_thread(queue_loaded.wait, 5)

    # Device is revoked in DB after load_pending read the snapshot, before disconnect() runs
    with sessions.begin() as db:
        db.get(Device, device_id).token_revoked = 1
        db.execute(delete(PendingCommand).where(PendingCommand.device_id == device_id))
    release_load.set()

    await asyncio.wait_for(endpoint_task, timeout=5)

    socket.close.assert_awaited_once_with(code=1008)
    socket.send_json.assert_not_awaited()
    socket.receive_json.assert_not_awaited()
    assert not hub.is_connected(device_id)


@pytest.mark.asyncio
async def test_websocket_stops_mid_drain_when_revoked_between_payloads(command_sessions, monkeypatch):
    from fastapi import WebSocketDisconnect
    from server.routers import ws as ws_router

    device_id = "revoked-mid-drain"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    with sessions() as db:
        await hub.send_command(device_id, "LOCK_NOW", db=db)
        await hub.send_command(device_id, "PURGE_DATA", db=db)

    monkeypatch.setattr(ws_router, "SessionLocal", sessions)
    monkeypatch.setattr(ws_router, "command_hub", hub)
    monkeypatch.setattr(ws_router, "decode_jwt_token", lambda _: {"sub": device_id, "type": "device_access"})

    sent_commands = []

    async def revoke_after_first_send(payload):
        sent_commands.append(payload["command"])
        with sessions.begin() as db:
            db.get(Device, device_id).token_revoked = 1

    socket = AsyncMock()
    socket.query_params = {}
    socket.headers = {"authorization": "Bearer fixture"}
    socket.send_json.side_effect = revoke_after_first_send
    socket.receive_json.side_effect = WebSocketDisconnect(code=1000)

    await ws_router.agent_websocket_endpoint(socket, device_id)

    assert sent_commands == ["LOCK_NOW"]
    socket.close.assert_awaited_once_with(code=1008)
    socket.receive_json.assert_not_awaited()
    assert not hub.is_connected(device_id)


@pytest.mark.asyncio
async def test_stale_ack_commit_serialized_with_reconnect_preserves_queue(command_sessions, monkeypatch):
    import time
    from fastapi import WebSocketDisconnect
    from sqlalchemy import event
    from threading import Event as ThreadEvent
    from server.routers import ws as ws_router

    device_id = "ack-commit-race"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    with sessions() as db:
        queued = await hub.send_command(device_id, "LOCK_NOW", db=db)

    monkeypatch.setattr(ws_router, "SessionLocal", sessions)
    monkeypatch.setattr(ws_router, "command_hub", hub)
    monkeypatch.setattr(ws_router, "decode_jwt_token", lambda _: {"sub": device_id, "type": "device_access"})

    old_waiting_recv = ThreadEvent()
    in_before_commit = ThreadEvent()
    reconnect_started = ThreadEvent()
    old_inbox = []
    old_inbox_ready = ThreadEvent()

    ws_old = AsyncMock()
    ws_old.query_params = {}
    ws_old.headers = {"authorization": "Bearer fixture"}

    async def old_recv():
        old_waiting_recv.set()
        await asyncio.to_thread(old_inbox_ready.wait, 5)
        old_inbox_ready.clear()
        item = old_inbox.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    ws_old.receive_json.side_effect = old_recv

    # Part 1: Pause right after DELETE (before commit), let ws_new reconnect completely, then resume ws_old.
    delete_paused = ThreadEvent()
    release_after_reconnect = ThreadEvent()
    paused_once = False

    @event.listens_for(sessions.kw["bind"], "after_cursor_execute")
    def _pause_after_delete(conn, cursor, statement, parameters, context, executemany):
        nonlocal paused_once
        if not paused_once and statement.lstrip().upper().startswith("DELETE FROM PENDING_COMMANDS"):
            paused_once = True
            delete_paused.set()
            assert release_after_reconnect.wait(timeout=5)

    old_task = asyncio.create_task(asyncio.to_thread(asyncio.run, ws_router.agent_websocket_endpoint(ws_old, device_id)))
    assert await asyncio.to_thread(old_waiting_recv.wait, 5)

    old_inbox.append({"msg_type": "COMMAND_ACK", "command_id": queued["command_id"]})
    old_inbox.append(WebSocketDisconnect(code=1000))
    old_inbox_ready.set()
    assert await asyncio.to_thread(delete_paused.wait, 5)

    new_waiting_recv = asyncio.Event()
    new_inbox: asyncio.Queue = asyncio.Queue()
    replayed_to_ws2 = []

    ws_2 = AsyncMock()
    ws_2.query_params = {}
    ws_2.headers = {"authorization": "Bearer fixture"}

    async def ws2_send(payload):
        replayed_to_ws2.append(payload["command_id"])

    async def ws2_recv():
        new_waiting_recv.set()
        item = await new_inbox.get()
        if isinstance(item, Exception):
            raise item
        return item

    ws_2.send_json.side_effect = ws2_send
    ws_2.receive_json.side_effect = ws2_recv

    ws2_task = asyncio.create_task(ws_router.agent_websocket_endpoint(ws_2, device_id))
    await asyncio.wait_for(new_waiting_recv.wait(), timeout=2)
    assert replayed_to_ws2 == [queued["command_id"]]

    release_after_reconnect.set()
    await asyncio.wait_for(old_task, timeout=5)

    # Stale ACK must have rolled back; command remains until ws_2 ACKs or another handover occurs
    with sessions() as db:
        assert hub.get_pending_commands(device_id, db=db) == [queued]

    # Part 2: Pause ws_2 inside SQLAlchemy `before_commit` (after unlocked checks, right before SQLite COMMIT)
    # while ws_3 initiates reconnect concurrently: reconnect must not replay stale state and lose the command.
    commit_hook_fired = False

    @event.listens_for(sessions, "before_commit")
    def _pause_in_before_commit(session):
        nonlocal commit_hook_fired
        if not commit_hook_fired:
            commit_hook_fired = True
            in_before_commit.set()
            assert reconnect_started.wait(timeout=5)
            time.sleep(0.05)

    ws2_thread_inbox = [
        {"msg_type": "COMMAND_ACK", "command_id": queued["command_id"]},
        WebSocketDisconnect(code=1000),
    ]
    await new_inbox.put(WebSocketDisconnect(code=1000))
    await asyncio.wait_for(ws2_task, timeout=2)

    ws_2b = AsyncMock()
    ws_2b.query_params = {}
    ws_2b.headers = {"authorization": "Bearer fixture"}
    ws2b_ready = ThreadEvent()

    async def ws2b_recv():
        ws2b_ready.set()
        item = ws2_thread_inbox.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    ws_2b.receive_json.side_effect = ws2b_recv
    ws2b_task = asyncio.create_task(
        asyncio.to_thread(asyncio.run, ws_router.agent_websocket_endpoint(ws_2b, device_id))
    )
    assert await asyncio.to_thread(in_before_commit.wait, 5)

    replayed_to_ws3 = []
    ws3_waiting = asyncio.Event()
    ws3_inbox: asyncio.Queue = asyncio.Queue()
    ws_3 = AsyncMock()
    ws_3.query_params = {}
    ws_3.headers = {"authorization": "Bearer fixture"}
    ws_3.send_json.side_effect = lambda payload: replayed_to_ws3.append(payload["command_id"])

    async def ws3_recv():
        ws3_waiting.set()
        item = await ws3_inbox.get()
        if isinstance(item, Exception):
            raise item
        return item

    ws_3.receive_json.side_effect = ws3_recv
    ws3_task = asyncio.create_task(ws_router.agent_websocket_endpoint(ws_3, device_id))
    reconnect_started.set()

    await asyncio.wait_for(ws2b_task, timeout=5)
    await asyncio.wait_for(ws3_waiting.wait(), timeout=5)
    await ws3_inbox.put(WebSocketDisconnect(code=1000))
    await asyncio.wait_for(ws3_task, timeout=2)

    event.remove(sessions.kw["bind"], "after_cursor_execute", _pause_after_delete)
    event.remove(sessions, "before_commit", _pause_in_before_commit)

    with sessions() as db:
        remaining_ids = [c["command_id"] for c in hub.get_pending_commands(device_id, db=db)]
    # Invariant: ws_3 must never replay a command that ws_2b's concurrent commit deleted from DB
    assert replayed_to_ws3 == remaining_ids


@pytest.mark.asyncio
async def test_revoke_serialized_between_can_deliver_and_send_json_blocks_delivery(command_sessions, monkeypatch):
    from fastapi import WebSocketDisconnect
    from starlette.requests import Request
    from threading import Event as ThreadEvent
    from server.routers import family as family_router
    from server.routers import ws as ws_router

    device_id = "revoke-between-check-and-send"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    with sessions() as db:
        await hub.send_command(device_id, "LOCK_NOW", db=db)
        parent = db.query(User).first()
        parent_id = parent.id

    checked_deliverable = ThreadEvent()
    release_sender = ThreadEvent()
    real_can_deliver = hub.can_deliver_command
    paused_once = False

    def pause_after_can_deliver(dev_id: str, command_id: str | None = None, *, db):
        nonlocal paused_once
        allowed = real_can_deliver(dev_id, command_id, db=db)
        if allowed is True and command_id is not None and not paused_once:
            paused_once = True
            checked_deliverable.set()
            assert release_sender.wait(timeout=5)
        return allowed

    monkeypatch.setattr(ws_router, "SessionLocal", sessions)
    monkeypatch.setattr(ws_router, "command_hub", hub)
    monkeypatch.setattr(family_router, "command_hub", hub)
    monkeypatch.setattr(ws_router, "decode_jwt_token", lambda _: {"sub": device_id, "type": "device_access"})
    monkeypatch.setattr(hub, "can_deliver_command", pause_after_can_deliver)

    socket = AsyncMock()
    socket.query_params = {}
    socket.headers = {"authorization": "Bearer fixture"}
    socket.receive_json.side_effect = WebSocketDisconnect(code=1000)

    endpoint_task = asyncio.create_task(
        asyncio.to_thread(asyncio.run, ws_router.agent_websocket_endpoint(socket, device_id))
    )
    assert await asyncio.to_thread(checked_deliverable.wait, 5)

    # Execute real revoke_device while sender is paused right after can_deliver() and before send_json()
    fake_request = Request({"type": "http", "client": ("127.0.0.1", 12345), "headers": []})
    with sessions() as revoke_db:
        current_user = revoke_db.get(User, parent_id)
        revoke_task = asyncio.create_task(
            family_router.revoke_device(
                device_id=device_id,
                request=fake_request,
                current_user=current_user,
                db=revoke_db,
            )
        )
        await asyncio.wait({revoke_task}, timeout=0.2)
        release_sender.set()
        await asyncio.wait_for(revoke_task, timeout=5)

    await asyncio.wait_for(endpoint_task, timeout=5)

    socket.send_json.assert_not_awaited()
    socket.close.assert_awaited_once_with(code=1008)
    assert not hub.is_connected(device_id)


@pytest.mark.asyncio
async def test_revoke_waits_for_in_flight_send_then_closes_before_next_command(command_sessions, monkeypatch):
    from fastapi import WebSocketDisconnect
    from starlette.requests import Request
    from server.routers import family as family_router
    from server.routers import ws as ws_router

    device_id = "revoke-during-in-flight-send"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    with sessions() as db:
        await hub.send_command(device_id, "LOCK_NOW", db=db)
        await hub.send_command(device_id, "PURGE_DATA", db=db)
        parent_id = db.query(User).first().id

    monkeypatch.setattr(ws_router, "SessionLocal", sessions)
    monkeypatch.setattr(ws_router, "command_hub", hub)
    monkeypatch.setattr(family_router, "command_hub", hub)
    monkeypatch.setattr(ws_router, "decode_jwt_token", lambda _: {"sub": device_id, "type": "device_access"})

    send_in_flight = asyncio.Event()
    release_send = asyncio.Event()
    timeline = []

    socket = AsyncMock()
    socket.query_params = {}
    socket.headers = {"authorization": "Bearer fixture"}
    socket.receive_json.side_effect = WebSocketDisconnect(code=1000)

    async def tracked_send(payload):
        timeline.append(("send_start", payload["command"]))
        send_in_flight.set()
        await release_send.wait()
        with sessions() as check_db:
            # While in-flight send finishes, revoke must not have committed yet
            assert check_db.get(Device, device_id).token_revoked == 0
        timeline.append(("send_end", payload["command"]))

    async def tracked_close(code=1008):
        timeline.append(("close", code))

    socket.send_json.side_effect = tracked_send
    socket.close.side_effect = tracked_close

    endpoint_task = asyncio.create_task(ws_router.agent_websocket_endpoint(socket, device_id))
    await asyncio.wait_for(send_in_flight.wait(), timeout=2)

    fake_request = Request({"type": "http", "client": ("127.0.0.1", 12345), "headers": []})
    with sessions() as revoke_db:
        current_user = revoke_db.get(User, parent_id)
        revoke_task = asyncio.create_task(
            family_router.revoke_device(
                device_id=device_id,
                request=fake_request,
                current_user=current_user,
                db=revoke_db,
            )
        )
        await asyncio.sleep(0.05)
        assert not revoke_task.done()
        release_send.set()
        await asyncio.wait_for(revoke_task, timeout=5)

    await asyncio.wait_for(endpoint_task, timeout=5)

    assert timeline == [
        ("send_start", "LOCK_NOW"),
        ("send_end", "LOCK_NOW"),
        ("close", 1008),
    ]
    with sessions() as check_db:
        assert check_db.get(Device, device_id).token_revoked == 1
        assert hub.get_pending_commands(device_id, db=check_db) == []


@pytest.mark.asyncio
async def test_failed_revocation_preserves_connection_and_pending_commands(command_sessions, monkeypatch):
    device_id = "failed-revoke"
    sessions = command_sessions(device_id)
    hub = CommandHub()
    websocket = AsyncMock()

    def load_pending():
        with sessions() as db:
            return hub.get_pending_commands(device_id, db=db)

    with sessions() as db:
        pending = await hub.send_command(device_id, "LOCK_NOW", db=db)
    assert await hub.connect(device_id, websocket, load_pending)

    with sessions() as db:
        device = db.get(Device, device_id)
        monkeypatch.setattr(db, "commit", MagicMock(side_effect=RuntimeError("storage error")))
        with pytest.raises(RuntimeError, match="storage error"):
            await hub.revoke_device(device, db=db)

    assert hub.is_active_websocket(device_id, websocket)
    websocket.close.assert_not_awaited()
    with sessions() as db:
        assert db.get(Device, device_id).token_revoked == 0
        assert hub.get_pending_commands(device_id, db=db) == [pending]
        latest = await hub.send_command(device_id, "UNLOCK", db=db)
    websocket.send_json.assert_awaited_with(latest)


def test_concurrent_writers_respect_sqlite_queue_capacity(command_sessions, monkeypatch):
    from server.services import command_hub as hub_module

    device_id = "one-slot"
    sessions = command_sessions(device_id)
    monkeypatch.setattr(hub_module, "MAX_PENDING_COMMANDS_PER_DEVICE", 1)
    starting = Barrier(2)

    def submit(command):
        with sessions() as db:
            starting.wait(timeout=5)
            try:
                return asyncio.run(CommandHub().send_command(device_id, command, db=db))
            except CommandQueueFull:
                return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, ["LOCK_NOW", "UNLOCK"]))

    accepted = [result for result in results if result is not None]
    assert len(accepted) == 1
    with sessions() as db:
        assert CommandHub.get_pending_commands(device_id, db=db) == accepted


def test_heartbeat_updates_policy_version_and_commands_report_realtime():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    engine = create_ogk_engine(f"sqlite:///{path}")
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            db = SessionLocal()
            user = User(email="hb_reg@example.com", password_hash="hash", role="parent")
            db.add(user)
            db.commit()
            child = Child(parent_id=user.id, display_name="Kid")
            db.add(child)
            db.commit()
            dev = Device(child_id=child.id, device_name="PC-1", fingerprint_hash="c" * 64, applied_policy_version=1)
            db.add(dev)
            db.commit()
            user_id, child_id, dev_id = user.id, child.id, dev.id
            db.close()

            from datetime import timedelta
            from server.auth.security import create_jwt_token

            parent_tok = create_jwt_token({"sub": user_id, "email": "hb_reg@example.com", "role": "parent"}, timedelta(hours=1))
            dev_tok = create_jwt_token({"sub": dev_id, "child_id": child_id, "type": "device_access"}, timedelta(minutes=15))

            hb = client.post(
                "/api/v1/heartbeat",
                headers={"Authorization": f"Bearer {dev_tok}"},
                json={"used_sec": 10, "local_utc": "2026-11-29T16:00:00Z", "monotonic_sec": 10.0, "policy_version": 5},
            )
            assert hb.status_code == 200
            db = SessionLocal()
            assert db.get(Device, dev_id).applied_policy_version == 5
            db.close()

            cmd_res = client.post(
                "/api/v1/commands",
                headers={"Authorization": f"Bearer {parent_tok}"},
                json={"child_id": child_id, "command": "LOCK_NOW"},
            )
            assert cmd_res.status_code == 200
            targets = cmd_res.json()["targets"]
            assert len(targets) == 1 and targets[0]["realtime"] is False
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
        if os.path.exists(path):
            os.remove(path)


def test_network_guard_replaces_empty_snapshot(tmp_path):
    db = AgentDatabase(tmp_path / "agent.db")
    db.save_snapshot("NETWORK_DNS", "[]")
    guard = NetworkDnsGuard(db=db)
    real = [{"name": "Wi-Fi", "dhcp": True, "dns": ["192.168.1.1"]}]
    guard._get_current_adapters_config = lambda: real
    assert guard.capture_and_save_snapshot() == real
    assert json.loads(db.get_snapshot("NETWORK_DNS")["data_json"]) == real


def test_ps_single_quote_escaping():
    assert _ps_single_quote("C:\\Users\\O'Brien\\Desktop") == "'C:\\Users\\O''Brien\\Desktop'"

"""Installer path handling, single tray icon and fast first connection.

1. Install folder: Browse input is normalised, unsafe folders are refused (UNC, drive root,
   child-writable areas, folders holding someone else's files), and only our own folder
   may ever be deleted by uninstall.
2. Payload copy reports monotonic progress, writes the ownership marker and replaces an
   older runtime.
3. In test mode none of the machine-changing steps (schtasks, registry, icacls, shortcuts,
   killing processes, deleting folders) touch the real PC.
4. GET_AGENT_HEALTH is read-only: it never drains the tray's warnings.
5. The sync loop retries a failed heartbeat after 3, 6 ... s instead of a flat minute.
6. One tray per session: the quit event lets the installer remove the old icon cleanly.
"""
import asyncio
import os
import sys
import uuid

import pytest

from agent import install_core as core
from agent.ipc.pipe_protocol import IpcEnvelope, IpcPipeHandler
from agent.sync import server_client as sc


# ------------------------------------------------------------------ 1. install folder
def test_normalize_appends_echokiddo_folder(tmp_path):
    assert core.normalize_install_dir(str(tmp_path)) == os.path.join(str(tmp_path), "EchoKiddo")
    named = tmp_path / "EchoKiddo"
    assert core.normalize_install_dir(f'  "{named}"  ') == str(named)
    assert core.normalize_install_dir("   ") == ""


def test_validate_accepts_new_and_own_folders(tmp_path):
    new_dir = str(tmp_path / "EchoKiddo")
    assert core.validate_install_dir(new_dir, forbidden_roots=[], check_drive=False) is None
    os.makedirs(new_dir)
    assert core.validate_install_dir(new_dir, forbidden_roots=[], check_drive=False) is None
    (tmp_path / "EchoKiddo" / core.INSTALL_MARKER).write_text("x")
    (tmp_path / "EchoKiddo" / "other.dll").write_text("x")
    assert core.validate_install_dir(new_dir, forbidden_roots=[], check_drive=False) is None


@pytest.mark.parametrize("bad", ["", r"\\server\share\EchoKiddo", "C:\\", "relative\\EchoKiddo"])
def test_validate_rejects_unsafe_paths(bad):
    assert core.validate_install_dir(bad, forbidden_roots=[], check_drive=False)


def test_validate_rejects_child_writable_and_foreign_folders(tmp_path):
    inside = str(tmp_path / "EchoKiddo")
    assert "Administrator" in core.validate_install_dir(inside, forbidden_roots=[str(tmp_path)],
                                                         check_drive=False)
    foreign = tmp_path / "Docs" / "EchoKiddo"
    foreign.mkdir(parents=True)
    (foreign / "luan_van.docx").write_text("x")
    assert core.validate_install_dir(str(foreign), forbidden_roots=[], check_drive=False)
    assert not core.is_our_install_dir(str(foreign), forbidden_roots=[])


def test_validate_rejects_overlong_path(tmp_path):
    deep = os.path.join(str(tmp_path), "a" * 200, "EchoKiddo")
    assert "quá dài" in core.validate_install_dir(deep, forbidden_roots=[], check_drive=False)


def test_default_user_writable_roots_cover_profile_and_temp():
    roots = core._user_writable_roots()
    for var in ("TEMP", "USERPROFILE"):
        if os.environ.get(var):
            assert os.path.normcase(os.path.normpath(os.environ[var])) in roots


# ------------------------------------------------------------------ 2. payload copy
def _fake_onedir(root):
    (root / "_internal" / "lib").mkdir(parents=True)
    (root / core.EXE_NAME).write_bytes(b"MZ" + b"0" * 4000)
    (root / "_internal" / "python313.dll").write_bytes(b"1" * 9000)
    (root / "_internal" / "lib" / "x.pyd").write_bytes(b"2" * 3000)
    return root


def test_copy_payload_progress_marker_and_runtime_replace(tmp_path):
    src = _fake_onedir(tmp_path / "payload")
    dest = tmp_path / "install" / "EchoKiddo"
    (dest / "_internal").mkdir(parents=True)
    (dest / "_internal" / "stale_old.dll").write_text("old")

    seen = []
    count = core.copy_payload(str(src), True, str(dest), on_progress=seen.append)
    assert count == 3
    assert seen == sorted(seen) and seen[-1] == pytest.approx(1.0)
    assert (dest / core.EXE_NAME).exists()
    assert (dest / "_internal" / "lib" / "x.pyd").exists()
    assert not (dest / "_internal" / "stale_old.dll").exists()
    assert (dest / core.INSTALL_MARKER).exists()
    assert core.is_our_install_dir(str(dest), forbidden_roots=[])


def test_copy_payload_onto_itself_is_a_noop(tmp_path):
    src = _fake_onedir(tmp_path / "EchoKiddo")
    seen = []
    assert core.copy_payload(str(src), True, str(src), on_progress=seen.append) == 0
    assert seen == [1.0]


def test_payload_source_in_dev_mode_has_nothing_to_copy():
    assert not getattr(sys, "frozen", False)
    assert core.payload_source() == (None, False)


# ------------------------------------------------------------------ 3. test-mode safety
def test_machine_changing_steps_are_noops_in_test_mode(tmp_path, monkeypatch):
    assert os.environ.get("OGK_TESTING") == "1"
    import subprocess
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: calls.append(a))

    dest = _fake_onedir(tmp_path / "EchoKiddo")
    (dest / core.INSTALL_MARKER).write_text("x")
    exe = str(dest / core.EXE_NAME)
    core.setup_scheduled_task(exe)
    core.remove_scheduled_task()
    core.create_shortcuts(exe)
    core.remove_shortcuts()
    core.start_agent(exe)
    assert core.harden_install_dir_acl(str(dest)) is False
    assert core.record_install(str(dest), exe) is False
    assert core.recorded_install_dir() is None
    assert core.stop_running_processes() == 0
    assert core.remove_install_dir(str(dest)) is False
    assert dest.exists() and calls == []


# ------------------------------------------------------------------ 4. read-only health
def test_agent_health_does_not_touch_session_status():
    status_calls = []
    handler = IpcPipeHandler(
        get_status_fn=lambda: status_calls.append(1) or {"warning": "W5"},
        get_health_fn=lambda: {"tray_registered": True, "server_online": False},
    )
    resp = handler.handle_envelope(IpcEnvelope(msg_type="GET_AGENT_HEALTH"))
    assert resp.type == "AGENT_HEALTH_RESPONSE"
    assert resp.payload == {"tray_registered": True, "server_online": False}
    assert status_calls == []


def test_service_health_payload_has_no_usage_data():
    from agent.service.win_service import OGKServiceCore
    core_obj = OGKServiceCore.__new__(OGKServiceCore)

    class _L:
        is_tray_registered = True
        is_unprotected_halt = False

    class _C:
        device_id = "device-0123456789"
        server_url = "https://user:secret@lab.example.org:8000/api/v1?token=abc"
        access_token = "tok-SECRET"
        last_heartbeat_ok = True
        last_heartbeat_at = 1700000000.0
        ws_connected = False

    class _P:
        is_running = True

    core_obj.session_launcher, core_obj.server_client, core_obj.dns_proxy = _L(), _C(), _P()
    health = core_obj._get_agent_health()
    # Connection status only: the host name (no path, query or credentials) and the end of
    # the device id, never tokens
    assert health == {"tray_registered": True, "unprotected_halt": False, "dns_proxy_running": True,
                      "enrolled": True, "server_online": True, "ws_connected": False,
                      "server_host": "lab.example.org", "device_short": "456789",
                      "last_heartbeat_at": 1700000000.0}
    assert "SECRET" not in repr(health) and "secret" not in repr(health)


# ------------------------------------------------------------------ 5. fast heartbeat retry
def test_sync_loop_retries_quickly_then_settles(monkeypatch):
    client = sc.AgentServerClient(server_url="https://example.invalid", device_id="d",
                                  access_token="t")
    outcomes = [RuntimeError("down"), RuntimeError("down"), None, None]
    uploads = []

    async def _heartbeat():
        result = outcomes.pop(0)
        if result is not None:
            raise result
        return {}

    async def _upload():
        uploads.append(1)
        raise RuntimeError("batch rejected")  # must not count as a heartbeat failure

    delays = []

    async def _wait(sec):
        delays.append(sec)
        if not outcomes:
            client._running = False

    client.send_heartbeat = _heartbeat
    client.upload_event_batch = _upload
    monkeypatch.setattr(client, "_wait_next_sync", _wait)
    client._running = True
    asyncio.run(client._sync_worker_loop())
    assert delays == [3.0, 6.0, 60.0, 60.0]
    assert len(uploads) == 2 and client.last_heartbeat_ok is True


def test_sync_loop_waits_briefly_for_pairing(monkeypatch):
    client = sc.AgentServerClient(server_url="https://example.invalid")
    delays = []

    async def _sleep(sec):
        delays.append(sec)
        client._running = False

    monkeypatch.setattr(sc.asyncio, "sleep", _sleep)
    client._running = True
    asyncio.run(client._sync_worker_loop())
    assert delays == [2.0]


# ------------------------------------------------------------------ 6. one tray icon
def test_agent_single_instance_is_open_in_test_mode():
    from agent.service.win_service import acquire_agent_single_instance
    assert acquire_agent_single_instance() is True


@pytest.mark.skipif(sys.platform != "win32", reason="named events are Windows-only")
def test_installer_quit_event_stops_the_tray(monkeypatch):
    import threading
    from agent.ui import tray_app

    name = f"Local\\EchoKiddoTrayQuitTest-{uuid.uuid4().hex}"
    monkeypatch.setattr(tray_app, "TRAY_QUIT_EVENT_NAME", name)
    monkeypatch.setattr(core, "TRAY_QUIT_EVENT_NAME", name)
    stopped = threading.Event()
    assert tray_app.watch_quit_event(stopped.set) is True
    assert core._signal_tray_quit() is True
    assert stopped.wait(3.0)


def test_tray_stop_before_icon_run_wins():
    from agent.ui.tray_app import TrayApplication
    app = TrayApplication(ipc_client=None, headless=True)
    app.stop()
    assert app.quit_requested is True and app.running is False


def test_installer_no_longer_spawns_a_tray():
    """The agent's session launcher owns the tray; the installer starting one too was the
    first of the two identical icons."""
    import inspect
    from agent import app_launcher
    source = inspect.getsource(app_launcher)
    assert ', "tray"]' not in source and "Popen([target_exe, \"tray\"" not in source
    assert "start_agent(" in inspect.getsource(app_launcher.run_installer_gui)

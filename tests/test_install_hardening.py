"""Second hardening pass on install / IPC / uninstall.

1. The agent task runs as LocalSystem (protects the child's own standard account), never
   stops after 72 h, restarts on failure and runs at normal priority.
2. The IPC pipe has an explicit DACL: a standard user (the tray, when the agent runs as
   SYSTEM) can read and write, but cannot create its own instance of the pipe.
3. Uninstall deletes the task before stopping the agent, and keeps agent.db (the only copy
   of the original network settings) when restoring them failed.
4. An install folder whose parent a standard account may rename is refused.
5. The windowed build logs to files (agent: ProgramData, tray: LocalAppData).
"""
import os
import sys
import uuid
import xml.etree.ElementTree as ET

import pytest

from agent import install_core as core
from agent.ipc import pipe_protocol as pp

TASK_NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}


# ------------------------------------------------------------------ 1. task definition
def test_task_xml_runs_as_system_without_time_limit():
    exe = r"C:\Program Files\Echo & Kiddo\EchoKiddo.exe"
    root = ET.fromstring(core.build_task_xml(exe).split("?>", 1)[1])
    get = lambda path: root.find(path, TASK_NS).text  # noqa: E731
    assert get("t:Principals/t:Principal/t:UserId") == "S-1-5-18"
    assert get("t:Settings/t:ExecutionTimeLimit") == "PT0S"
    assert get("t:Settings/t:Priority") == "4"
    assert get("t:Settings/t:Hidden") == "false"
    assert get("t:Settings/t:MultipleInstancesPolicy") == "IgnoreNew"
    assert get("t:Settings/t:DisallowStartIfOnBatteries") == "false"
    assert root.find("t:Settings/t:RestartOnFailure", TASK_NS) is not None
    assert root.find("t:Triggers/t:BootTrigger", TASK_NS) is not None
    assert root.find("t:Triggers/t:LogonTrigger", TASK_NS) is not None
    assert get("t:Actions/t:Exec/t:Command") == exe          # '&' survives escaping
    assert get("t:Actions/t:Exec/t:Arguments") == "agent"


# ------------------------------------------------------------------ 2. pipe security
def test_pipe_dacl_never_lets_users_create_instances():
    assert "D:P" in pp.PIPE_SDDL                       # protected: nothing inherited
    iu_ace = [a for a in pp.PIPE_SDDL.split("(") if a.endswith(";;;IU)")]
    assert len(iu_ace) == 1
    mask = int(iu_ace[0].split(";")[2], 16)
    assert mask & 0x1 and mask & 0x2                   # read / write data
    assert not mask & 0x4                              # FILE_CREATE_PIPE_INSTANCE
    assert not mask & (0x40000 | 0x80000)              # WRITE_DAC / WRITE_OWNER
    assert not pp.PIPE_CLIENT_ACCESS & 0x40000000      # client asks for no GENERIC_WRITE


@pytest.mark.skipif(sys.platform != "win32", reason="named pipes are Windows-only")
def test_pipe_round_trip_with_the_dacl(monkeypatch):
    assert pp.build_pipe_security_attributes() is not None
    monkeypatch.setattr(pp, "PIPE_NAME", "\\\\.\\pipe\\OGKTest-" + uuid.uuid4().hex)
    server = pp.IpcServer(pp.IpcPipeHandler(get_health_fn=lambda: {"ok": True}))
    server.start()
    try:
        client = pp.IpcClient()
        for _ in range(3):  # every call needs a fresh server instance
            resp = client.send_request(pp.IpcEnvelope(msg_type="GET_AGENT_HEALTH"), timeout=2)
            assert resp is not None and resp.payload == {"ok": True}
    finally:
        server.stop()


# ------------------------------------------------------------------ 3. uninstall
def test_cleanup_keeps_agent_db_when_dns_restore_fails(tmp_path, monkeypatch):
    from agent.cleanup import ogk_cleanup
    from agent.core.agent_db import AgentDatabase

    db_path = tmp_path / "OGK" / "agent.db"
    db_path.parent.mkdir()
    AgentDatabase(str(db_path)).save_snapshot("NETWORK_DNS", '[{"name": "Ethernet", "dhcp": true}]')
    monkeypatch.setattr(ogk_cleanup.NetworkDnsGuard, "restore_original_dns", lambda self: False)

    ok = ogk_cleanup.perform_clean_rollback(db_path=str(db_path), force=True,
                                            remove_service=False, delete_data_dir=True)
    assert ok is False
    assert db_path.exists()
    assert AgentDatabase(str(db_path)).has_active_snapshot("NETWORK_DNS")


def test_cleanup_still_succeeds_without_any_snapshot(tmp_path):
    from agent.cleanup import ogk_cleanup
    db_path = tmp_path / "OGK" / "agent.db"
    db_path.parent.mkdir()
    assert ogk_cleanup.perform_clean_rollback(db_path=str(db_path), force=True,
                                              remove_service=False, delete_data_dir=True)
    assert not db_path.parent.exists()


class _FakeTk:
    def withdraw(self): pass
    def destroy(self): pass
    def iconphoto(self, *a): pass


def _record_cleanup(monkeypatch, rollback_ok: bool, authorized: bool = True):
    from agent import app_launcher
    from agent.cleanup import ogk_cleanup
    calls = []
    monkeypatch.setattr(app_launcher, "is_admin", lambda: True)
    monkeypatch.setattr(app_launcher.tk, "Tk", _FakeTk)
    monkeypatch.setattr(app_launcher, "_apply_icon", lambda win: None)
    monkeypatch.setattr(app_launcher, "authorize_uninstall",
                        lambda parent: calls.append("authorize") or authorized)
    monkeypatch.setattr(core, "recorded_install_dir", lambda: r"C:\Program Files\EchoKiddo")
    for name in ("record_uninstall", "remove_scheduled_task", "stop_running_processes",
                 "remove_shortcuts", "remove_install_record", "remove_install_dir"):
        monkeypatch.setattr(core, name, lambda *a, _n=name: calls.append(_n))
    monkeypatch.setattr(ogk_cleanup, "perform_clean_rollback",
                        lambda **k: calls.append("rollback") or rollback_ok)
    code = app_launcher.run_cleanup_cli()
    return code, calls


def test_uninstall_deletes_the_task_before_stopping_the_agent(monkeypatch):
    code, calls = _record_cleanup(monkeypatch, rollback_ok=True)
    assert code == 0
    assert calls[:5] == ["authorize", "record_uninstall", "remove_scheduled_task",
                         "stop_running_processes", "rollback"]
    assert "remove_install_dir" in calls


def test_uninstall_without_the_parent_pin_changes_nothing(monkeypatch):
    code, calls = _record_cleanup(monkeypatch, rollback_ok=True, authorized=False)
    assert code == 1
    assert calls == ["authorize"]


def test_failed_rollback_keeps_the_uninstall_tools(monkeypatch):
    code, calls = _record_cleanup(monkeypatch, rollback_ok=False)
    assert code == 1
    assert "remove_install_dir" not in calls and "remove_shortcuts" not in calls


# ------------------------------------------------------------------ 4. ancestor ACL
@pytest.mark.skipif(sys.platform != "win32", reason="NTFS ACLs are Windows-only")
def test_parent_writable_by_users_is_refused(tmp_path):
    import ntsecuritycon
    import win32security

    shared = tmp_path / "Shared"
    shared.mkdir()
    # A temporary folder of this test only: give Everyone full control on it
    everyone = win32security.ConvertStringSidToSid("S-1-1-0")
    sd = win32security.GetFileSecurity(str(shared), win32security.DACL_SECURITY_INFORMATION)
    dacl = sd.GetSecurityDescriptorDacl()
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, everyone)
    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    win32security.SetFileSecurity(str(shared), win32security.DACL_SECURITY_INFORMATION, sd)

    target = str(shared / "EchoKiddo")
    assert core._risky_ancestor(target) == str(shared)
    assert core._risky_ancestor(core.DEFAULT_INSTALL_DIR) is None


# ------------------------------------------------------------------ staged upgrade
def _fake_app(root, version: bytes):
    (root / "_internal").mkdir(parents=True)
    (root / core.EXE_NAME).write_bytes(b"MZ" + version)
    (root / "_internal" / "lib.dll").write_bytes(version)
    return root


def test_upgrade_swaps_in_the_complete_new_version(tmp_path):
    dest = _fake_app(tmp_path / "EchoKiddo", b"old")
    (dest / "_internal" / "stale.dll").write_text("old")
    src = _fake_app(tmp_path / "payload", b"new")
    assert core.install_payload(str(src), True, str(dest)) == 2
    assert (dest / core.EXE_NAME).read_bytes() == b"MZnew"
    assert not (dest / "_internal" / "stale.dll").exists()
    assert not (tmp_path / "EchoKiddo.new").exists() and not (tmp_path / "EchoKiddo.old").exists()


def test_failed_copy_leaves_the_installed_version_untouched(tmp_path, monkeypatch):
    dest = _fake_app(tmp_path / "EchoKiddo", b"old")
    src = _fake_app(tmp_path / "payload", b"new")

    def _broken(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(core, "copy_payload", _broken)
    with pytest.raises(OSError):
        core.install_payload(str(src), True, str(dest))
    assert (dest / core.EXE_NAME).read_bytes() == b"MZold"
    assert not (tmp_path / "EchoKiddo.new").exists()


def test_failed_acl_hardening_aborts_install_and_rolls_back_staging(tmp_path, monkeypatch):
    import stat
    import subprocess

    dest = _fake_app(tmp_path / "EchoKiddo", b"old")
    src = _fake_app(tmp_path / "payload", b"new")
    monkeypatch.setattr(core, "system_changes_allowed", lambda: True)
    monkeypatch.setattr(core.sys, "platform", "win32")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, returncode=5, stdout=b"", stderr=b"Access is denied"),
    )

    # Upgrade path: existing install stays intact, staging is removed
    with pytest.raises(RuntimeError, match="ACL"):
        core.install_payload(str(src), True, str(dest))
    assert (dest / core.EXE_NAME).read_bytes() == b"MZold"
    assert not (tmp_path / "EchoKiddo.new").exists()

    # Fresh install path: target is never created, staging is removed
    fresh_dest = tmp_path / "FreshEchoKiddo"
    with pytest.raises(RuntimeError, match="ACL"):
        core.install_payload(str(src), True, str(fresh_dest))
    assert not fresh_dest.exists()
    assert not (tmp_path / "FreshEchoKiddo.new").exists()

    # Read-only files inside staging are also cleaned up on rollback
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, returncode=0, stdout=b"", stderr=b""),
    )
    bad_src = tmp_path / "bad_payload"
    bad_src.mkdir()
    ro_file = bad_src / "readonly.dll"
    ro_file.write_bytes(b"ro")
    os.chmod(ro_file, stat.S_IREAD)
    try:
        with pytest.raises(RuntimeError, match="EchoKiddo.exe"):
            core.install_payload(str(bad_src), True, str(fresh_dest))
        assert not (tmp_path / "FreshEchoKiddo.new").exists()
    finally:
        os.chmod(ro_file, stat.S_IWRITE | stat.S_IREAD)


def test_harden_install_dir_acl_checks_child_reset_oserror_and_non_win32(tmp_path, monkeypatch):
    import subprocess

    dest = _fake_app(tmp_path / "EchoKiddo", b"old")
    monkeypatch.setattr(core, "system_changes_allowed", lambda: True)
    monkeypatch.setattr(core.sys, "platform", "win32")

    calls = []

    def _child_reset_fails(cmd, **kw):
        calls.append(list(cmd))
        rc = 1 if "/reset" in cmd else 0
        return subprocess.CompletedProcess(cmd, returncode=rc, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", _child_reset_fails)
    assert core.harden_install_dir_acl(str(dest)) is False
    assert any("/reset" in c for c in calls)

    # In-place reinstall (src == dest) must also fail if ACL / child reset fails
    with pytest.raises(RuntimeError, match="ACL"):
        core.install_payload(str(dest), True, str(dest))

    # Missing icacls binary (OSError) returns False cleanly
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: (_ for _ in ()).throw(FileNotFoundError("no icacls")))
    assert core.harden_install_dir_acl(str(dest)) is False

    # Non-Windows platform cannot apply Windows ACLs -> real install must abort
    monkeypatch.setattr(core.sys, "platform", "linux")
    with pytest.raises(RuntimeError, match="ACL"):
        core.install_payload(str(dest), True, str(tmp_path / "LinuxDest"))
    assert not (tmp_path / "LinuxDest").exists()
    assert not (tmp_path / "LinuxDest.new").exists()


@pytest.mark.parametrize("mode", ["fresh", "upgrade", "inplace_child_acl_fail"])
def test_installer_sequence_stops_before_task_or_launch_when_acl_fails(tmp_path, monkeypatch, mode):
    import subprocess
    from agent import app_launcher

    src = _fake_app(tmp_path / "payload", b"new")
    if mode == "fresh":
        target = tmp_path / "EchoKiddo"
        payload_dir = src
    elif mode == "upgrade":
        target = _fake_app(tmp_path / "EchoKiddo", b"old")
        payload_dir = src
    else:
        target = _fake_app(tmp_path / "EchoKiddo", b"old")
        payload_dir = target

    monkeypatch.setattr(core, "system_changes_allowed", lambda: True)
    monkeypatch.setattr(core.sys, "platform", "win32")
    monkeypatch.setattr(core, "payload_source", lambda: (str(payload_dir), True))
    monkeypatch.setattr(core, "recorded_install_dir", lambda: None)
    monkeypatch.setattr(core, "stop_running_processes", lambda: 0)

    def _icacls_fail(cmd, **kw):
        if mode == "inplace_child_acl_fail":
            rc = 1 if "/reset" in cmd else 0
        else:
            rc = 5
        return subprocess.CompletedProcess(cmd, returncode=rc, stdout=b"", stderr=b"denied")

    monkeypatch.setattr(subprocess, "run", _icacls_fail)

    privileged_calls = []
    for step_fn in ("setup_scheduled_task", "create_shortcuts", "record_install", "start_agent"):
        monkeypatch.setattr(core, step_fn, lambda *a, _n=step_fn: privileged_calls.append(_n))

    events = []
    app_launcher.run_install_sequence(
        install_dir=str(target),
        server_url="https://127.0.0.1:8000",
        pairing_code="",
        pin="",
        saved_server_url="https://127.0.0.1:8000",
        post=lambda *ev: events.append(ev),
        wait_online=lambda seen: {},
    )

    assert privileged_calls == []
    assert ("step", "copy", "fail", "lỗi") in events
    finish_events = [ev for ev in events if ev[0] == "finish"]
    assert len(finish_events) == 1
    assert finish_events[0][1] is False
    assert "ACL" in finish_events[0][2]
    assert not (tmp_path / "EchoKiddo.new").exists()
    if mode == "fresh":
        assert not target.exists()
    else:
        assert (target / core.EXE_NAME).read_bytes() == b"MZold"


@pytest.mark.parametrize("healthy_after_restart", [True, False])
def test_failed_upgrade_restarts_registered_agent(tmp_path, monkeypatch, healthy_after_restart):
    from agent import app_launcher

    previous = _fake_app(tmp_path / "EchoKiddo", b"old")
    payload = _fake_app(tmp_path / "payload", b"new")
    calls = []
    monkeypatch.setattr(core, "payload_source", lambda: (str(payload), True))
    monkeypatch.setattr(core, "recorded_install_dir", lambda: str(previous))
    monkeypatch.setattr(core, "agent_processes_alive", lambda: True)
    monkeypatch.setattr(core, "stop_running_processes", lambda: calls.append("stopped") or 0)

    def fail_copy(*args, **kwargs):
        calls.append("copy")
        raise RuntimeError("ACL thất bại")

    monkeypatch.setattr(core, "install_payload", fail_copy)
    monkeypatch.setattr(core, "restart_registered_agent", lambda: calls.append("restart") or healthy_after_restart)
    events = []
    app_launcher.run_install_sequence(str(previous), "https://127.0.0.1:8000", "", "",
                                      "https://127.0.0.1:8000", lambda *args: events.append(args),
                                      lambda seen: {})

    assert calls == ["stopped", "copy", "restart"]
    assert (previous / core.EXE_NAME).read_bytes() == b"MZold"
    finish = [event for event in events if event[0] == "finish"]
    assert len(finish) == 1 and finish[0][1] is False
    expected = "đã hoạt động trở lại" if healthy_after_restart else "Chưa xác nhận được"
    assert expected in finish[0][2]


# ------------------------------------------------------------------ fast user switching
def test_stale_tray_of_switched_away_user_does_not_count(monkeypatch):
    from agent.service.session_launcher import SessionAgentLauncher
    launcher = SessionAgentLauncher()
    active = {"id": 2}
    monkeypatch.setattr(launcher, "_active_session_id", lambda: active["id"])
    launched = []
    monkeypatch.setattr(launcher, "_launch_into_active_session", lambda: launched.append(active["id"]) or True)

    assert launcher.mark_tray_ready(session_id=1) is False      # old user's tray
    assert launcher.is_tray_registered is False
    assert launcher.mark_tray_ready(session_id=2) is True
    assert launcher.trigger_launch_if_needed() is True and launched == []

    active["id"] = 3                                              # user switch
    launcher.trigger_launch_if_needed()
    assert launched == [3] and launcher.is_tray_registered is False


def test_tray_ready_carries_its_session_id():
    from agent.ipc.pipe_protocol import IpcEnvelope, IpcPipeHandler
    seen = []
    handler = IpcPipeHandler(on_tray_ready_fn=lambda: seen.append(1))
    handler.handle_envelope(IpcEnvelope(msg_type="TRAY_READY", payload={"session_id": 4}))
    assert handler.last_tray_session_id == 4 and seen == [1]
    handler.handle_envelope(IpcEnvelope(msg_type="TRAY_READY", payload={"session_id": "x"}))
    assert handler.last_tray_session_id is None


# ------------------------------------------------------------------ restore accounting
def test_failed_secondary_dns_restore_is_reported(monkeypatch, tmp_path):
    from agent.core.agent_db import AgentDatabase
    from agent.platform import network_guard as ng
    if sys.platform != "win32":
        pytest.skip("netsh path is Windows-only")
    db = AgentDatabase(str(tmp_path / "agent.db"))
    db.save_snapshot("NETWORK_DNS", '[{"name": "Ethernet", "dhcp": false, "dns": ["1.1.1.1", "8.8.8.8"]}]')
    monkeypatch.setattr(ng, "_netsh", lambda cmd: "add dnsservers" not in cmd)
    monkeypatch.setattr(ng, "flush_dns_cache", lambda: True)
    assert ng.NetworkDnsGuard(db=db).restore_original_dns() is False
    assert db.has_active_snapshot("NETWORK_DNS")


def test_absent_adapter_restore_keeps_snapshot_if_still_locked_in_registry(monkeypatch, tmp_path):
    import psutil
    from agent.core.agent_db import AgentDatabase
    from agent.platform import network_guard as ng
    if sys.platform != "win32":
        pytest.skip("Windows registry/netsh path only")

    monkeypatch.setattr(ng, "system_changes_allowed", lambda: True)
    monkeypatch.setattr(ng, "flush_dns_cache", lambda: True)
    monkeypatch.setattr(psutil, "net_if_stats", lambda: {"Wi-Fi": object()})

    # 1. Unplugged USB adapter whose registry key STILL holds 127.0.0.1 must NOT be skipped as restored
    db_locked = AgentDatabase(str(tmp_path / "locked.db"))
    db_locked.save_snapshot(
        "NETWORK_DNS",
        '[{"name": "USB-Eth", "guid": "{GUID-USB}", "dhcp": true, "dns": ["192.168.1.1"]}]',
    )
    monkeypatch.setattr(
        ng,
        "_reg_value",
        lambda root, guid, val_name: "127.0.0.1" if (guid == "{GUID-USB}" and val_name == "NameServer" and root == ng._TCPIP4) else None,
    )
    monkeypatch.setattr(ng, "_netsh", lambda cmd: False)
    assert ng.NetworkDnsGuard(db=db_locked).restore_original_dns() is False
    assert db_locked.has_active_snapshot("NETWORK_DNS")

    # 2. Removed virtual VPN adapter with no loopback lock left in registry IS safely skipped
    db_gone = AgentDatabase(str(tmp_path / "gone.db"))
    db_gone.save_snapshot(
        "NETWORK_DNS",
        '[{"name": "wg0", "guid": "{GUID-WG}", "dhcp": true, "dns": []}]',
    )
    monkeypatch.setattr(ng, "_reg_value", lambda root, guid, val_name: None)
    assert ng.NetworkDnsGuard(db=db_gone).restore_original_dns() is True
    assert not db_gone.has_active_snapshot("NETWORK_DNS")


# ------------------------------------------------------------------ 5. log files
def test_log_files_land_in_protected_or_per_user_folders(monkeypatch):
    from agent import app_launcher
    monkeypatch.setenv("ProgramData", r"C:\ProgramData")
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\kid\AppData\Local")
    assert app_launcher._log_file_for("agent") == os.path.join(r"C:\ProgramData", "OGK", "logs", "agent.log")
    assert app_launcher._log_file_for("tray") == os.path.join(r"C:\Users\kid\AppData\Local", "EchoKiddo", "tray.log")

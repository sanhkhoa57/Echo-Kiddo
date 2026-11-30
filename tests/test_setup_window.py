"""Issue 4: the Setup & connection window can be reopened after install (tray menu, desktop
and Start Menu shortcuts, Apps & features > Modify), shows the connection status, and any
change of pairing is guarded by the parent PIN."""
import os
import types

import pytest
from argon2 import PasswordHasher

from agent import install_core as core


def _hash(pin: str) -> str:
    return PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(pin)


def _paired_db(tmp_path, pin_hash=None, url="https://old.example.org:8000"):
    from agent.core.agent_db import AgentDatabase
    path = tmp_path / "agent.db"
    db = AgentDatabase(path)
    db.save_device_credentials(device_id="dev-OLD-abcdef", child_id="child-1", access_token="tok-OLD",
                               refresh_token="ref-OLD", server_url=url, policy_hmac_secret="sec-OLD",
                               offline_pin_hash=pin_hash)
    return path, db


# ------------------------------------------------------------------ shortcuts
def test_shortcuts_open_tray_and_setup_window_on_desktop_and_start_menu():
    plan = core.shortcut_plan(r"C:\EK\EchoKiddo.exe", r"C:\Users\Public\Desktop", r"C:\SM\Echo Kiddo")
    assert sorted((args, os.path.basename(path)) for args, path, _d in plan) == sorted([
        ("tray", "Echo Kiddo.lnk"), ("setup", "Echo Kiddo - Cài đặt & Kết nối.lnk"),
        ("tray", "Echo Kiddo.lnk"), ("setup", "Echo Kiddo - Cài đặt & Kết nối.lnk"),
    ])
    assert {os.path.dirname(p) for _a, p, _d in plan} == {r"C:\Users\Public\Desktop", r"C:\SM\Echo Kiddo"}
    # No shortcut runs the uninstaller straight away any more
    assert all(args != "cleanup" for args, _p, _d in plan)


def test_remove_shortcuts_also_removes_legacy_and_start_menu(tmp_path, monkeypatch):
    desktop, start = tmp_path / "Desktop", tmp_path / "Programs" / "Echo Kiddo"
    desktop.mkdir()
    start.mkdir(parents=True)
    for name in core.SHORTCUT_NAMES + core.LEGACY_SHORTCUT_NAMES:
        (desktop / name).write_text("x")
    for name in core.SHORTCUT_NAMES:
        (start / name).write_text("x")
    (desktop / "Other app.lnk").write_text("x")
    monkeypatch.setattr(core, "system_changes_allowed", lambda: True)
    monkeypatch.setattr(core, "_desktop_dirs", lambda: [str(desktop)])
    monkeypatch.setattr(core, "_start_menu_dir", lambda: str(start))
    core.remove_shortcuts()
    assert sorted(os.listdir(desktop)) == ["Other app.lnk"]
    assert not start.exists()


# ------------------------------------------------------------------ pairing changes
def test_pairing_change_rules():
    paired = {"paired": True, "server_url": "https://old.example.org:8000"}
    assert core.pairing_change(paired, "https://old.example.org:8000/", "") == "none"
    assert core.pairing_change(paired, "https://old.example.org:8000", "ABCD1234") == "pair"
    # Old tokens and policy key must never go to another server
    assert core.pairing_change(paired, "https://evil.example.com", "") == "url_without_code"
    unpaired = {"paired": False, "server_url": "https://127.0.0.1:8000"}
    assert core.pairing_change(unpaired, "https://lan.example:8000", "") == "none"


def test_saved_pairing_shows_host_and_short_id_never_tokens(tmp_path):
    path, _db = _paired_db(tmp_path, url="https://user:pw@old.example.org:8000/x?y=1")
    info = core.saved_pairing(str(path))
    assert info["paired"] is True
    assert info["server_host"] == "old.example.org"
    assert info["device_short"] == "abcdef"
    shown = {k: v for k, v in info.items() if k != "server_url"}
    assert "tok-OLD" not in repr(shown) and "sec-OLD" not in repr(shown) and "pw" not in repr(shown)


def test_saved_pairing_never_reads_the_real_db_in_tests():
    assert core.saved_pairing()["paired"] is False


def test_commit_pairing_overwrites_a_token_the_old_agent_saved_meanwhile(tmp_path):
    path, db = _paired_db(tmp_path)
    db.save_device_credentials(device_id="dev-NEW", child_id="child-2", access_token="tok-NEW",
                               refresh_token="ref-NEW", server_url="https://new.example.org",
                               policy_hmac_secret="sec-NEW")
    db.save_device_credentials(access_token="tok-OLD", refresh_token="ref-OLD")  # old agent refresh
    client = types.SimpleNamespace(device_id="dev-NEW", child_id="child-2", access_token="tok-NEW",
                                   refresh_token="ref-NEW", server_url="https://new.example.org",
                                   device_secret="sec-NEW", pinned_cert_fingerprint=None)
    core.commit_pairing(client, str(path))
    creds = db.get_device_credentials()
    assert (creds["device_id"], creds["access_token"], creds["refresh_token"], creds["policy_hmac_secret"]) == \
        ("dev-NEW", "tok-NEW", "ref-NEW", "sec-NEW")


def test_enroll_cli_needs_the_parent_pin_to_pair_again(tmp_path):
    from agent.service.win_service import run_enroll_cli
    path, _db = _paired_db(tmp_path, pin_hash=_hash("2468"))
    assert run_enroll_cli("ABCD1234", db_path=path) == 3
    assert run_enroll_cli("ABCD1234", db_path=path, parent_pin="1111") == 3
    # The right PIN passes the gate (the invalid code then fails validation, no network)
    assert run_enroll_cli("bad", db_path=path, parent_pin="2468") == 2


def test_enroll_cli_without_pin_on_fresh_pc_is_not_blocked(tmp_path):
    from agent.service.win_service import run_enroll_cli
    assert run_enroll_cli("bad", db_path=tmp_path / "agent.db") == 2


# ------------------------------------------------------------------ connection status text
@pytest.mark.parametrize("saved,health,tone,head", [
    ({}, None, "idle", "Chưa ghép đôi, Echo Kiddo chưa chạy"),
    ({"paired": True}, None, "danger", "Echo Kiddo chưa chạy trên máy này"),
    ({}, {"enrolled": True, "unprotected_halt": True}, "danger", "Tạm dừng bảo vệ: biểu tượng khay không hiện được"),
    ({}, {"enrolled": False}, "idle", "Chưa ghép đôi với Dashboard"),
    ({"revoked": True}, {"enrolled": False}, "idle", "Bố mẹ đã gỡ thiết bị này khỏi Dashboard"),
    ({}, {"enrolled": True, "server_online": True}, "ok", "Đã kết nối với Dashboard"),
    ({}, {"enrolled": True, "server_online": False}, "warn", "Đang chạy nhưng chưa kết nối được máy chủ"),
])
def test_describe_connection(saved, health, tone, head):
    got_tone, got_head, _detail = core.describe_connection(saved, health)
    assert (got_tone, got_head) == (tone, head)


def test_describe_connection_detail():
    health = {"enrolled": True, "server_online": True, "server_host": "lab.example.org",
              "device_short": "456789", "last_heartbeat_at": 1000.0}
    _t, _h, detail = core.describe_connection({}, health, now=1000.0 + 180)
    assert detail == "Máy chủ: lab.example.org · Mã thiết bị: …456789 · Đồng bộ lần cuối: 3 phút trước"


# ------------------------------------------------------------------ processes
def test_tray_parent_of_the_setup_window_is_stopped_on_uninstall(monkeypatch):
    """The window opened from the tray menu has the tray as parent: it must not be spared."""
    import psutil

    def fake(pid, args):
        return types.SimpleNamespace(pid=pid, cmdline=lambda: args)

    parents = [fake(10, ["EchoKiddo.exe", "tray"]), fake(11, ["explorer.exe"])]
    monkeypatch.setattr(psutil, "Process", lambda *a: types.SimpleNamespace(parents=lambda: parents))
    own = core._own_process_ids()
    assert 10 not in own and 11 in own and os.getpid() in own


# ------------------------------------------------------------------ entry points
def test_setup_command_opens_the_window_in_manage_mode(monkeypatch):
    from agent import app_launcher as al
    seen = {}
    monkeypatch.setattr(al, "run_installer_gui", lambda manage=False: seen.setdefault("manage", manage) and 0)
    monkeypatch.setattr(al.sys, "argv", ["EchoKiddo.exe", "setup"])
    monkeypatch.setattr(al, "_setup_logging", lambda cmd: None)
    al.main()
    assert seen == {"manage": True}


def test_tray_menu_opens_setup_window_elevated(monkeypatch):
    from agent.ui import tray_app
    program, params, _cwd = tray_app.setup_window_command()
    assert params.endswith("setup") and "app_launcher.py" in params
    assert tray_app.open_setup_window() is False  # never shows a UAC prompt in tests


def test_tray_connection_status_is_read_only(caplog):
    from agent.ui.tray_app import TrayApplication

    class _Client:
        sent = []

        def send_request(self, env):
            self.sent.append(env.type)
            return types.SimpleNamespace(payload={"enrolled": True, "server_online": True,
                                                  "server_host": "lab.example.org"})

    client = _Client()
    app = TrayApplication(ipc_client=client, headless=True)
    with caplog.at_level("INFO"):
        app.show_connection_status()
    assert client.sent == ["GET_AGENT_HEALTH"]
    assert "Đã kết nối với Dashboard" in caplog.text and "lab.example.org" in caplog.text

"""A screen-time lock must not close Windows' own programs, and must not spam notices."""
import pytest

from agent.core import app_controller as ac


@pytest.fixture(autouse=True)
def _windows_env(monkeypatch):
    for name, value in {"SystemRoot": r"C:\Windows", "ProgramData": r"C:\ProgramData",
                        "ProgramFiles": r"C:\Program Files", "ProgramW6432": r"C:\Program Files",
                        "ProgramFiles(x86)": r"C:\Program Files (x86)"}.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("path", [
    r"C:\Windows\System32\backgroundTaskHost.exe",
    r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\DefenderSessionHelper.exe",
    r"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe",
    r"C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_1_x64\Widgets.exe",
])
def test_windows_components_survive_a_lock(path):
    assert ac.is_windows_component(path)


@pytest.mark.parametrize("path", [
    "",
    r"C:\Users\child\Downloads\DefenderSessionHelper.exe",
    r"C:\Windows\Temp\svchost_game.exe",
    r"C:\Windows\System32\spool\drivers\color\game.exe",
    r"C:\Windows\..\Games\game.exe",
    r"C:\Program Files\Game\game.exe",
    r"C:\Program Files\WindowsApps\RobloxCorporation.Roblox_1_x64\Roblox.exe",
    r"C:\ProgramData\Games\game.exe",
])
def test_games_and_writable_folders_are_still_closed(path):
    assert not ac.is_windows_component(path)


def test_lock_scan_spares_by_folder_not_name(monkeypatch):
    class _Proc:
        def __init__(self, pid, exe):
            self.pid = pid
            self.info = {"pid": pid, "name": "defendersessionhelper.exe", "exe": exe}

    procs = [_Proc(900001, r"C:\Windows\System32\DefenderSessionHelper.exe"),
             _Proc(900002, r"C:\Users\child\DefenderSessionHelper.exe")]
    monkeypatch.setattr(ac.psutil, "process_iter", lambda attrs: iter(procs))
    monkeypatch.setattr(ac, "get_process_session_id", lambda pid: 1)
    found = ac.AppController().scan_and_enforce(app_rules=[], is_locked=True, dry_run=True)
    assert [v["pid"] for v in found] == [900002]


def test_a_lock_raises_one_notice_for_many_programs(tmp_path):
    from agent.service.win_service import OGKServiceCore
    core = OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    for name in ("a.exe", "b.exe", "c.exe"):
        core._note_block(name, ac.LOCK_BLOCK_REASON)
    core._note_block("blocked.example", "Chính sách")
    assert [b["subject"] for b in core._recent_blocks] == ["a.exe", "blocked.example"]


def test_reopened_blocked_app_is_announced_again_but_websites_keep_long_cooldown(tmp_path, monkeypatch):
    from agent.service import win_service
    clock = {"now": 1000.0}
    monkeypatch.setattr(win_service.time, "monotonic", lambda: clock["now"])
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    reason = "Application is on the blocklist (Policy block)"

    for _ in range(6):                      # one Chrome launch = many processes, one scan
        core._note_app_block("chrome.exe", reason)
    core._note_block("blocked.example", "Chính sách")
    clock["now"] += win_service.APP_BLOCK_NOTIFY_COOLDOWN_SEC + 1   # child reopens Chrome
    core._note_app_block("chrome.exe", reason)
    core._note_block("blocked.example", "Chính sách")              # still inside 30 s

    assert [b["subject"] for b in core._recent_blocks] == ["chrome.exe", "blocked.example", "chrome.exe"]


def test_block_notices_wait_their_turn_instead_of_being_dropped(monkeypatch):
    from agent.ui.tray_app import TrayApplication
    app = TrayApplication(headless=True)
    app.headless = False
    opened = []
    monkeypatch.setattr(app, "_open_block_window", lambda s, r: opened.append(s))

    app.show_block_explanation("msedge.exe", "x")   # on screen
    app.show_block_explanation("chrome.exe", "x")   # same scan: must wait, not vanish
    app.show_block_explanation("chrome.exe", "x")   # already waiting
    app.show_block_explanation("msedge.exe", "x")   # already on screen
    assert opened == ["msedge.exe"]

    app._block_notice_closed()                      # child clicks "Em đã hiểu"
    assert opened == ["msedge.exe", "chrome.exe"]
    app._block_notice_closed()
    assert app._block_showing is None
    app.show_block_explanation("chrome.exe", "x")   # reopened later: shown again
    assert opened == ["msedge.exe", "chrome.exe", "chrome.exe"]


def test_reasons_shown_to_the_child_are_vietnamese():
    from agent.ui.tray_app import block_reason_vi
    assert "khóa máy" in block_reason_vi(ac.LOCK_BLOCK_REASON)
    assert "bố mẹ" in block_reason_vi("Application is on the blocklist (Policy block)")

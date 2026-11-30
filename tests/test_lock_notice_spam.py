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


def test_reasons_shown_to_the_child_are_vietnamese():
    from agent.ui.tray_app import block_reason_vi
    assert "khóa máy" in block_reason_vi(ac.LOCK_BLOCK_REASON)
    assert "bố mẹ" in block_reason_vi("Application is on the blocklist (Policy block)")

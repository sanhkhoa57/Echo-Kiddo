"""A screen-time lock must never terminate the agent itself or its tray."""
import os
import sys

from agent.core import app_controller as ac


class _Proc:
    def __init__(self, pid, name, exe):
        self.pid = pid
        self.info = {"pid": pid, "name": name, "exe": exe}


def test_lock_spares_agent_and_tray_but_not_a_renamed_copy(monkeypatch):
    agent_exe = r"C:\Program Files\EchoKiddo\EchoKiddo.exe"
    procs = [
        _Proc(os.getpid(), "echokiddo.exe", agent_exe),
        _Proc(900001, "echokiddo.exe", agent_exe),  # tray / one-file bootloader
        _Proc(900002, "echokiddo.exe", r"C:\Users\child\Downloads\EchoKiddo.exe"),
    ]
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", agent_exe)
    monkeypatch.setattr(ac.psutil, "process_iter", lambda attrs: iter(procs))
    monkeypatch.setattr(ac, "get_process_session_id", lambda pid: 1)

    violations = ac.AppController().scan_and_enforce(app_rules=[], is_locked=True, dry_run=True)

    assert [v["pid"] for v in violations] == [900002]

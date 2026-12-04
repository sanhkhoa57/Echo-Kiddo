"""Session 0 Breakout and Tray Process Launcher (FR-F5-09, Section 3.2).
Launches OGK-Tray into active interactive user sessions (Session 1+) using WTS APIs.
Enforces the strict No-Stealth-Mode anti-abuse guardrail:
If Tray UI fails to display after 3 attempts, switches service to UNPROTECTED_HALT.
"""
import ctypes
from ctypes import wintypes
import logging
import os
import subprocess
import sys
import time
from typing import Optional, Callable

logger = logging.getLogger("OGK.SessionLauncher")

_IS_WINDOWS = sys.platform == "win32"
if _IS_WINDOWS:
    try:
        import win32ts
        import win32security
        import win32process
        import win32con
        import win32profile
        import win32api
    except ImportError:
        pass


def _current_process_session_id() -> Optional[int]:
    """Returns the Windows Session ID of this process (0 = Service, >=1 = interactive user)."""
    if not _IS_WINDOWS:
        return None
    try:
        sid = wintypes.DWORD()
        if ctypes.windll.kernel32.ProcessIdToSessionId(wintypes.DWORD(os.getpid()), ctypes.byref(sid)):
            return int(sid.value)
    except Exception:
        pass
    return None


class SessionAgentLauncher:
    """Manages spawning OGK-Tray into active user desktop sessions from Session 0."""

    def __init__(
        self,
        tray_script_or_exe_path: Optional[str] = None,
        on_unprotected_halt_callback: Optional[Callable[[], None]] = None,
        max_launch_attempts: int = 3,
        ready_timeout_sec: float = 20.0,
    ):
        self.tray_path = tray_script_or_exe_path or os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "ui", "tray_app.py"
        )
        self.on_unprotected_halt_callback = on_unprotected_halt_callback
        self.max_launch_attempts = max_launch_attempts
        # How long a spawned tray may take to confirm its icon (TRAY_READY) before the
        # launch counts as a failed attempt.
        self.ready_timeout_sec = ready_timeout_sec
        # time.monotonic() of the last real spawn still waiting for TRAY_READY
        self.awaiting_ready_since: Optional[float] = None

        # Health tracking
        self.consecutive_failed_attempts: int = 0
        self.is_tray_registered: bool = False
        self.tray_session_id: Optional[int] = None  # session of the registered tray
        self.is_unprotected_halt: bool = False
        self.last_launch_time: float = 0.0

    def _active_session_id(self) -> Optional[int]:
        """The session in front of the screen: this process's own one when it runs in a
        user session, else the first WTSActive session. None when unknown / nobody."""
        if not _IS_WINDOWS:
            return None
        own = _current_process_session_id()
        if own is not None and own != 0:
            return own
        try:
            for s in win32ts.WTSEnumerateSessions():
                if s.get("State") == 0 and s.get("SessionId") != 0:
                    return s.get("SessionId")
        except Exception:
            pass
        return None

    def mark_tray_ready(self, session_id: Optional[int] = None) -> bool:
        """Called when OGK-Tray confirms it is running and tray icon is visible. A tray
        left in a switched-away session (Fast User Switching) does not count: the user
        now at the screen must get a tray of their own. Returns True when accepted."""
        if session_id is not None:
            active = self._active_session_id()
            if active is not None and active != session_id:
                logger.info("TRAY_READY from inactive session %s ignored (active: %s)", session_id, active)
                return False
        self.tray_session_id = session_id
        self.is_tray_registered = True
        self.consecutive_failed_attempts = 0
        self.awaiting_ready_since = None
        if self.is_unprotected_halt:
            logger.info("Tray UI reconnected! Clearing UNPROTECTED_HALT.")
            self.is_unprotected_halt = False
        logger.info("Tray UI confirmed visible and healthy.")
        return True

    def mark_tray_disconnected(self) -> None:
        """Called when Tray UI disconnects or crashes."""
        self.is_tray_registered = False

    def trigger_launch_if_needed(self) -> bool:
        """
        Periodically invoked (e.g. every 3s).
        Finds active user session and spawns Tray UI if not already registered.
        """
        if self.is_tray_registered:
            if self.tray_session_id is None:
                return True
            active = self._active_session_id()
            if active is None or active == self.tray_session_id:
                return True
            # Fast User Switching: the registered tray belongs to the previous user
            logger.info("Active session changed %s -> %s: launching a tray for it",
                        self.tray_session_id, active)
            self.is_tray_registered = False
            self.tray_session_id = None

        if self.is_unprotected_halt:
            # Already in halt state to respect No-Stealth-Mode
            return False

        # A tray process was spawned but has not confirmed its icon yet
        if self.awaiting_ready_since is not None:
            if time.monotonic() - self.awaiting_ready_since < self.ready_timeout_sec:
                return False  # still within the deadline; do not spawn duplicates
            # Spawned but never became visible: that is a failed attempt too
            self.awaiting_ready_since = None
            logger.warning("Tray UI was launched but sent no TRAY_READY within %.0fs", self.ready_timeout_sec)
            if self._register_failed_attempt():
                return False

        # Throttle launch attempts to every 3 seconds (monotonic so clock changes never freeze relaunch)
        now = time.monotonic()
        if self.last_launch_time > 0.0 and (now - self.last_launch_time) < 3.0:
            return False
        self.last_launch_time = now

        success = self._launch_into_active_session()
        if not success:
            self._register_failed_attempt()
            return False

        return success

    def _register_failed_attempt(self) -> bool:
        """Counts one failed attempt. Returns True when UNPROTECTED_HALT was entered."""
        self.consecutive_failed_attempts += 1
        logger.warning(
            "Failed to launch Tray UI (Attempt %d/%d)",
            self.consecutive_failed_attempts,
            self.max_launch_attempts,
        )

        # Strict guardrail: If tray fails 3 times, switch to UNPROTECTED_HALT
        if self.consecutive_failed_attempts >= self.max_launch_attempts:
            logger.critical(
                "OGK-Tray failed to display after %d attempts! "
                "Enforcing UNPROTECTED_HALT: Halting protection to prevent stealth monitoring.",
                self.max_launch_attempts,
            )
            self.is_unprotected_halt = True
            if self.on_unprotected_halt_callback:
                try:
                    self.on_unprotected_halt_callback()
                except Exception as e:
                    logger.error("Error in UNPROTECTED_HALT callback: %s", e)
            return True
        return False

    def _launch_into_active_session(self) -> bool:
        """Spawns Tray UI into the interactive desktop session.

        When running as a Windows Service in Session 0 (LocalSystem), breaks out into
        the user session via WTSQueryUserToken + CreateProcessAsUser.
        When already running inside the user's interactive session (e.g. Scheduled Task
        or console mode), spawns the tray directly without requiring SE_TCB_NAME.
        """
        if not _IS_WINDOWS:
            logger.debug("Non-windows environment: mock launching Tray UI")
            return True

        user_token = None
        primary_token = None
        proc_handle = None
        thread_handle = None
        try:
            # 1. Enumerate sessions to find active console / interactive session
            sessions = win32ts.WTSEnumerateSessions()
            active_session_id = None
            for s in sessions:
                state = s.get("State")
                # WTSActive = 0
                if state == 0 and s.get("SessionId") != 0:
                    active_session_id = s.get("SessionId")
                    break

            if active_session_id is None:
                # No active user logged in
                return True

            # 1b. Already running inside the active interactive session (not Session 0):
            # WTSQueryUserToken requires SE_TCB_NAME (LocalSystem only), so spawn directly.
            # An agent started by the logon task already lives in its user's session: the
            # tray belongs in that same session, whatever WTSEnumerateSessions lists first.
            my_session_id = _current_process_session_id()
            if my_session_id is not None and my_session_id != 0:
                active_session_id = my_session_id
                cmd = [sys.executable, "tray"] if getattr(sys, "frozen", False) else [sys.executable, self.tray_path]
                proc = subprocess.Popen(
                    cmd,
                    cwd=os.path.dirname(os.path.abspath(sys.executable)),
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                logger.info("Launched OGK-Tray directly in Session %d with PID %d", active_session_id, proc.pid)
                self.awaiting_ready_since = time.monotonic()
                return True

            # 2. Get user token for active session (Session 0 LocalSystem path)
            user_token = win32ts.WTSQueryUserToken(active_session_id)

            # 3. Duplicate token to Primary token. pywin32 order is
            #    (token, ImpersonationLevel, DesiredAccess, TokenType); the old call swapped
            #    the last two and failed, so a SYSTEM service could never show its tray.
            primary_token = win32security.DuplicateTokenEx(
                user_token,
                win32security.SecurityIdentification,
                win32con.MAXIMUM_ALLOWED,
                win32security.TokenPrimary,
            )

            # 4. Prepare environment block
            env = win32profile.CreateEnvironmentBlock(primary_token, False)

            # 5. Build startup info with lpDesktop = "winsta0\\default"
            startup = win32process.STARTUPINFO()
            startup.lpDesktop = r"winsta0\default"

            # 6. Command line
            if getattr(sys, "frozen", False):
                cmd_line = f'"{sys.executable}" tray'
            else:
                python_exe = sys.executable
                cmd_line = f'"{python_exe}" "{self.tray_path}"'

            # 7. CreateProcessAsUser
            create_flags = getattr(win32con, "CREATE_NO_WINDOW", 0x08000000) | win32con.CREATE_UNICODE_ENVIRONMENT
            proc_handle, thread_handle, pid, tid = win32process.CreateProcessAsUser(
                primary_token,
                None,
                cmd_line,
                None,
                None,
                False,
                create_flags,
                env,
                os.path.dirname(os.path.abspath(sys.executable)),  # onedir: _internal sits beside the exe
                startup
            )
            logger.info("Launched OGK-Tray into Session %d with PID %d", active_session_id, pid)
            # The launch only counts once the tray confirms its icon with TRAY_READY
            self.awaiting_ready_since = time.monotonic()
            return True

        except Exception as e:
            logger.error("CreateProcessAsUser error: %s", e)
            return False
        finally:
            for handle in (thread_handle, proc_handle, primary_token, user_token):
                if handle is not None:
                    try:
                        win32api.CloseHandle(handle)
                    except Exception:
                        pass

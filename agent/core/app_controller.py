"""App Controller and PE Inspector for OGK-Agent (FR-F2-01, FR-F2-02, Section 8.1).
Scans running processes, verifies SHA-256 with LRU cache, inspects PE Header OriginalFileName,
matches against Blocklist/Allowlist and category quotas, and terminates violating processes.
"""
import os
import sys
import time
import hashlib
import logging
from collections import OrderedDict
from typing import List, Dict, Any, Optional, Set, Tuple, Callable
import psutil

logger = logging.getLogger("OGK.AppController")

# System-critical processes that must NEVER be terminated
WHITELISTED_SYSTEM_EXES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe",
    "dwm.exe", "explorer.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe",
    "conhost.exe", "cmd.exe", "powershell.exe", "python.exe", "py.exe",
    "pythonw.exe", "winlogon.exe", "logonui.exe", "lockapp.exe", "userinit.exe",
    "runtimebroker.exe", "searchhost.exe", "searchapp.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "textinputhost.exe", "applicationframehost.exe",
    "securityhealthsystray.exe", "securityhealthservice.exe", "audiodg.exe",
    "dllhost.exe", "wudfhost.exe", "spoolsv.exe", "msmpeng.exe", "smartscreen.exe",
    "ogk_service.exe", "ogk_tray.exe", "echokiddo.exe", "echokiddosetup.exe"
}
# Our own binary's name: spared by name only when its path cannot be checked
OWN_EXE_NAMES = {"echokiddo.exe"}
_PYTHON_DEV_NAMES = {"python.exe", "pythonw.exe", "py.exe"}


def spared_by_name(proc_name: str, exe_path: str) -> bool:
    """System exes are spared only when they actually live in a protected Windows folder
    (or when their path cannot be read because they run as SYSTEM). A game or interpreter
    copied/renamed into a user folder as svchost.exe or python.exe must NOT escape."""
    if proc_name not in WHITELISTED_SYSTEM_EXES:
        return False
    if not exe_path:
        return True
    if proc_name in OWN_EXE_NAMES:
        if getattr(sys, "frozen", False):
            return False
        return True
    if proc_name in _PYTHON_DEV_NAMES:
        # Only spare the exact interpreter running the agent in non-frozen dev mode
        return (not getattr(sys, "frozen", False)) and (
            os.path.normcase(exe_path) == os.path.normcase(sys.executable)
        )
    return is_windows_component(exe_path)


LOCK_BLOCK_REASON = "Screen time lock active (outside allowed schedule or daily quota reached)"

# Folders under %SystemRoot% that a standard account can write to: never spared by path.
# Paths are compared with "/" separators.
_WRITABLE_WINDOWS_SUBDIRS = (
    "temp", "tasks", "tracing", "debug/wia", "registration/crmlog",
    "system32/tasks", "syswow64/tasks", "system32/spool/drivers/color",
)


def _norm(path: str) -> str:
    return path.replace("\\", "/").lower()


def is_windows_component(exe_path: str) -> bool:
    """True for programs that belong to Windows itself (or to the VM guest tools). A lock
    must not terminate them: Windows starts them again at once, so every scan killed them
    again and raised another notice, and killing e.g. Defender helpers harms the PC.
    Judged by folder, never by name, and only folders a standard account cannot write to,
    so a game renamed to look like a system file is still closed."""
    if not exe_path:
        return False
    path = _norm(exe_path)
    if "/../" in path:
        return False

    def env(name: str, default: str) -> str:
        return _norm(os.environ.get(name) or default).rstrip("/")

    windows = env("SystemRoot", "C:/Windows")
    if path.startswith(windows + "/"):
        rest = path[len(windows) + 1:]
        return not any(rest.startswith(sub + "/") for sub in _WRITABLE_WINDOWS_SUBDIRS)

    roots = [env("ProgramData", "C:/ProgramData") + "/microsoft/windows defender"]
    program_dirs = {env("ProgramFiles", "C:/Program Files"),
                    env("ProgramW6432", "C:/Program Files"),
                    env("ProgramFiles(x86)", "C:/Program Files (x86)")}
    for base in program_dirs:
        roots += [base + "/" + tail for tail in (
            "windows defender", "windows defender advanced threat protection",
            "common files/microsoft shared", "microsoft/edgewebview",
            "vmware/vmware tools", "common files/vmware",
            "oracle/virtualbox guest additions")]
    if any(path.startswith(root + "/") for root in roots):
        return True
    # Windows' own Store packages (widgets, security UI). Games from the Store are not these.
    return any(path.startswith(base + "/windowsapps/" + prefix)
               for base in program_dirs
               for prefix in (
                   "microsoftwindows.",
                   "microsoft.windows.",
                   "microsoft.sechealthui",
                   "microsoft.widgetsplatformruntime",
               ))


def get_process_session_id(pid: int) -> Optional[int]:
    """Windows session of a process (0 = services, >=1 = interactive user), or None."""
    try:
        import ctypes
        from ctypes import wintypes
        sid = wintypes.DWORD()
        if ctypes.windll.kernel32.ProcessIdToSessionId(wintypes.DWORD(pid), ctypes.byref(sid)):
            return int(sid.value)
    except Exception:
        pass
    return None


def is_own_process(pid: Optional[int], exe_path: str) -> bool:
    """The agent must never kill itself or its tray: a lock would then leave adapter DNS
    on 127.0.0.1 with no proxy behind it. The packaged build (EchoKiddo.exe, including the
    one-file bootloader parent and the tray) is matched by full path, never by name."""
    if pid == os.getpid():
        return True
    if not getattr(sys, "frozen", False) or not exe_path:
        return False
    return os.path.normcase(exe_path) == os.path.normcase(sys.executable)


def budget_exhausted(category: str, cat_quotas: Dict[str, Any], cat_used: Dict[str, int]) -> Tuple[bool, int]:
    """(over_budget, limit_min). A negative budget (-1) means unlimited."""
    try:
        limit_min = int(cat_quotas[category])
    except (KeyError, TypeError, ValueError):
        return False, -1
    if limit_min < 0:
        return False, limit_min
    return cat_used.get(category, 0) >= limit_min * 60, limit_min

_HAS_WIN32 = False
try:
    import win32api
    _HAS_WIN32 = True
except ImportError:
    pass


def extract_pe_original_filename(exe_path: str) -> Optional[str]:
    """
    Extracts the OriginalFileName from Windows PE version resource info.
    Returns None if absent or running on non-Windows/test environment.
    """
    if not _HAS_WIN32 or not os.path.exists(exe_path):
        return None

    try:
        translations = win32api.GetFileVersionInfo(exe_path, "\\VarFileInfo\\Translation") or ()
        blocks = [f"{lang:04x}{codepage:04x}" for lang, codepage in translations]
    except Exception:
        blocks = []
    # The file's own language first, then the standard language blocks
    for block in blocks + ["040904b0", "040904e4", "000004b0", "04090000"]:
        try:
            orig = win32api.GetFileVersionInfo(exe_path, f"\\StringFileInfo\\{block}\\OriginalFilename")
        except Exception:
            continue
        name = str(orig or "").strip()
        if name:
            # Localised Windows programs report their language file, e.g. NOTEPAD.EXE.MUI
            return name[:-4] if name.lower().endswith(".mui") else name
    return None


class Sha256LruCache:
    """LRU Cache for file hashes and PE original file names (Section 8.1, maxsize=512)."""

    def __init__(self, maxsize: int = 512):
        self.maxsize = maxsize
        self._cache: OrderedDict[Tuple[str, int, int], Tuple[str, Optional[str]]] = OrderedDict()

    def get_or_compute(self, exe_path: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Returns (sha256_hex, original_filename).
        Cache key is (normalized_path, mtime_ns, size_bytes).
        """
        if not exe_path or not os.path.exists(exe_path):
            return None, None

        try:
            st = os.stat(exe_path)
            cache_key = (os.path.normcase(os.path.abspath(exe_path)), st.st_mtime_ns, st.st_size)
        except Exception:
            return None, None

        if cache_key in self._cache:
            self._cache.move_to_end(cache_key)
            return self._cache[cache_key]

        # Cache miss: compute SHA-256
        sha256_hex = None
        try:
            h = hashlib.sha256()
            with open(exe_path, "rb") as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            sha256_hex = h.hexdigest().lower()
        except Exception as e:
            logger.debug("Failed to hash file %s: %s", exe_path, e)

        # Extract OriginalFileName
        orig_name = extract_pe_original_filename(exe_path)

        result = (sha256_hex, orig_name)

        if len(self._cache) >= self.maxsize:
            self._cache.popitem(last=False)
        self._cache[cache_key] = result
        return result


class AppController:
    """Monitors running processes, detects violations, and enforces app blocking."""

    def __init__(self, event_buffer=None, on_blocked_callback: Optional[Callable[[str, str], None]] = None):
        self.event_buffer = event_buffer
        self.on_blocked_callback = on_blocked_callback
        self.cache = Sha256LruCache(maxsize=512)
        # Categories (from matched app rules) that had a running program in the last scan;
        # the service feeds them to ScreenTimeManager so each category has its own counter.
        self.last_running_categories: Set[str] = set()

    def scan_and_enforce(
        self,
        app_rules: List[Dict[str, Any]],
        category_quotas: Optional[Dict[str, int]] = None,
        category_used: Optional[Dict[str, int]] = None,
        is_locked: bool = False,
        policy_id: str = "default_policy",
        dry_run: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Scans running processes and terminates any blocked or overtime apps.
        Returns a list of violation records.
        """
        violations = []
        running_categories: Set[str] = set()
        cat_quotas = category_quotas or {}
        cat_used = category_used or {}

        # Index app rules for fast lookup
        rule_by_exe: Dict[str, Dict[str, Any]] = {}
        rule_by_sha256: Dict[str, Dict[str, Any]] = {}
        rule_by_orig_name: Dict[str, Dict[str, Any]] = {}

        for rule in app_rules:
            has_sha = bool(rule.get("sha256"))
            if has_sha:
                rule_by_sha256[rule["sha256"].lower()] = rule
            if rule.get("original_filename"):
                rule_by_orig_name[rule["original_filename"].lower()] = rule
            # Rules pinned to a SHA-256 must match by hash, not fall back to filename for another binary
            if rule.get("exe_name") and not has_sha:
                rule_by_exe[rule["exe_name"].lower()] = rule

        own_pid = os.getpid()
        terminated: List[psutil.Process] = []

        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            try:
                proc_pid = proc.info.get('pid')
                proc_name = (proc.info.get('name') or "").lower()
                exe_path = proc.info.get('exe') or ""

                if (
                    proc_pid == own_pid
                    or not proc_name
                    or spared_by_name(proc_name, exe_path)
                ):
                    continue
                if is_own_process(proc.info.get('pid'), exe_path):
                    continue

                # Only compute SHA-256 / PE OriginalFileName if we have rules requiring them
                # or if the process name already matches a rule
                needs_deep_inspect = bool(rule_by_sha256 or rule_by_orig_name) or (proc_name in rule_by_exe)
                sha256_hex, orig_name = (None, None)
                if exe_path and needs_deep_inspect:
                    sha256_hex, orig_name = self.cache.get_or_compute(exe_path)
                orig_name_clean = orig_name.lower() if orig_name else None

                # 1. Match specific rule (Priority: SHA-256 > OriginalFileName > Exe Name)
                matched_rule = None
                if sha256_hex and sha256_hex in rule_by_sha256:
                    matched_rule = rule_by_sha256[sha256_hex]
                elif orig_name_clean and orig_name_clean in rule_by_orig_name:
                    matched_rule = rule_by_orig_name[orig_name_clean]
                elif proc_name in rule_by_exe:
                    matched_rule = rule_by_exe[proc_name]

                # Services (session 0) are never the child's program, whatever the rule says
                session_id = None
                if matched_rule or is_locked:
                    session_id = get_process_session_id(proc.info['pid'])
                    if session_id == 0:
                        continue

                is_blocked = False
                reason = ""
                category = matched_rule.get("category", "unclassified") if matched_rule else "unclassified"

                # Check action in rule
                if matched_rule:
                    if matched_rule.get("action") == "block":
                        is_blocked = True
                        reason = f"Application is on the blocklist ({matched_rule.get('reason', 'Policy block')})"

                # Check category quota (e.g. gaming limit reached). Only programs the parent
                # classified (matched rule) count; unknown processes are never budget-killed.
                if not is_blocked and matched_rule and category in cat_quotas:
                    over, limit_min = budget_exhausted(category, cat_quotas, cat_used)
                    if over:
                        is_blocked = True
                        reason = f"Category '{category}' daily limit ({limit_min} min) reached"

                # Check global lock: only the child's own programs in the interactive session,
                # never services running in session 0.
                if not is_blocked and is_locked and not is_windows_component(exe_path):
                    if session_id is not None:
                        is_blocked = True
                        reason = LOCK_BLOCK_REASON

                if matched_rule and not is_blocked:
                    running_categories.add(category)

                if is_blocked:
                    # Terminate the process if not in dry_run
                    if not dry_run and self._terminate_process(proc, proc_name, reason):
                        terminated.append(proc)

                    violation = {
                        "pid": proc.info['pid'],
                        "name": proc_name,
                        "sha256": sha256_hex,
                        "original_filename": orig_name,
                        "reason": reason,
                        "category": category,
                    }
                    violations.append(violation)

                    # Emit blocked_app event to buffer
                    if self.event_buffer:
                        try:
                            self.event_buffer.record_event(
                                event_type="blocked_app",
                                subject=proc_name,
                                policy_id=policy_id,
                                duration_sec=0
                            )
                        except Exception as ev_err:
                            # Logging must never suppress the child-facing notification below
                            logger.debug("Could not record blocked_app event: %s", ev_err)

                    # Notify UI callback
                    if self.on_blocked_callback:
                        try:
                            self.on_blocked_callback(proc_name, reason)
                        except Exception as cb_err:
                            logger.error("Callback error: %s", cb_err)

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as e:
                logger.debug("Error inspecting process %s: %s", proc.info.get('pid'), e)

        if terminated:
            self._reap(terminated)
        if not dry_run:
            self.last_running_categories = running_categories
        return violations

    def _terminate_process(self, proc: psutil.Process, name: str, reason: str) -> bool:
        """Asks the process to exit without waiting. True when it still has to be reaped."""
        try:
            logger.info("Terminating blocked process '%s' (PID %d): %s", name, proc.pid, reason)
            proc.terminate()
            return True
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied:
            logger.warning("Access denied when trying to terminate '%s' (PID %d)", name, proc.pid)
        except Exception as e:
            logger.error("Failed to terminate process '%s' (PID %d): %s", name, proc.pid, e)
        return False

    @staticmethod
    def _reap(procs: List[psutil.Process]) -> None:
        """One shared 1-second grace period for every terminated process, then a hard kill.
        Waiting 1 s per process used to freeze the monitoring loop (and the child's timer)
        for many seconds whenever a lock closed several apps at once."""
        try:
            _, alive = psutil.wait_procs(procs, timeout=1.0)
        except Exception as e:
            logger.debug("wait_procs failed: %s", e)
            alive = procs
        for proc in alive:
            try:
                proc.kill()
            except psutil.Error:
                pass


# Shell / lock-screen processes excluded from foreground app usage reporting (F3)
IGNORED_FOREGROUND_EXES = {
    "system", "idle", "dwm.exe", "explorer.exe", "lockapp.exe", "logonui.exe",
    "searchhost.exe", "searchapp.exe", "shellexperiencehost.exe",
    "startmenuexperiencehost.exe", "textinputhost.exe", "applicationframehost.exe",
    "taskhostw.exe", "sihost.exe", "ctfmon.exe", "ogk_service.exe", "ogk_tray.exe",
    "echokiddo.exe",
}


# The service updates the tracker every 1-3 s; a longer silence means the PC slept
USAGE_MAX_GAP_SEC = 90.0


class AppUsageTracker:
    """Tracks foreground application usage and emits strict 7-field app_start/app_stop events (FR-F3-01).

    Emits:
      - `app_start` (duration_sec=0) when the child focuses an application.
      - `app_stop` (duration_sec=elapsed) when switching apps, becoming idle/locked,
        shutting down, or every `flush_interval_sec` (default 60s) during continuous use
        so Dashboard reports stay fresh without double counting.
    """

    def __init__(self, event_buffer=None, flush_interval_sec: float = 60.0):
        self.event_buffer = event_buffer
        self.flush_interval_sec = max(5.0, float(flush_interval_sec))
        self.current_app: Optional[str] = None
        self._segment_start_mono: Optional[float] = None
        self._last_update_mono: Optional[float] = None
        self._last_policy_id: str = "1"

    def _emit(self, event_type: str, subject: str, policy_id: str, duration_sec: int = 0) -> None:
        if not self.event_buffer or not subject:
            return
        try:
            self.event_buffer.record_event(
                event_type=event_type,
                subject=subject,
                policy_id=str(policy_id or "1"),
                duration_sec=max(0, int(duration_sec)),
            )
        except Exception as e:
            logger.debug("Could not record %s event for %s: %s", event_type, subject, e)

    @staticmethod
    def _clean_app_name(raw_name: Optional[str]) -> Optional[str]:
        if not raw_name or not isinstance(raw_name, str):
            return None
        base = os.path.basename(raw_name.strip()).lower()
        if not base or base in IGNORED_FOREGROUND_EXES:
            return None
        return base

    def update(
        self,
        foreground_app: Optional[str],
        is_active: bool = True,
        policy_id: str = "1",
        now_mono: Optional[float] = None,
    ) -> None:
        """Advances active foreground session tracking."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        target_app = self._clean_app_name(foreground_app) if is_active else None

        # Sleep / hibernate is not use: end the open segment where it was last seen
        last, self._last_update_mono = self._last_update_mono, now
        if last is not None and now - last > USAGE_MAX_GAP_SEC and self._segment_start_mono is not None:
            seen = int(round(last - self._segment_start_mono))
            if self.current_app is not None and seen >= 1:
                self._emit("app_stop", self.current_app, self._last_policy_id, duration_sec=seen)
            self.current_app = None
            self._segment_start_mono = None

        if target_app != self.current_app:
            if self.current_app is not None and self._segment_start_mono is not None:
                elapsed = int(round(max(0.0, now - self._segment_start_mono)))
                if elapsed >= 1:
                    self._emit("app_stop", self.current_app, self._last_policy_id, duration_sec=elapsed)

            self.current_app = target_app
            self._segment_start_mono = now if target_app is not None else None
            self._last_policy_id = str(policy_id or "1")
            if target_app is not None:
                self._emit("app_start", target_app, self._last_policy_id, duration_sec=0)
            return

        # Same foreground app remains active: periodically flush elapsed chunk
        if self.current_app is not None and self._segment_start_mono is not None:
            elapsed_float = max(0.0, now - self._segment_start_mono)
            if elapsed_float >= self.flush_interval_sec:
                elapsed = int(round(elapsed_float))
                self._last_policy_id = str(policy_id or self._last_policy_id)
                self._emit("app_stop", self.current_app, self._last_policy_id, duration_sec=elapsed)
                self._segment_start_mono = now

    def flush(self, policy_id: Optional[str] = None, now_mono: Optional[float] = None) -> None:
        """Closes and persists any open foreground app segment."""
        self.update(
            None,
            is_active=False,
            policy_id=policy_id or self._last_policy_id,
            now_mono=now_mono,
        )

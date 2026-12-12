"""Screen Time Monitor and Anti-Clock Tampering Engine (FR-F1, M6, ADR-01).
Implements:
1. Real screen-time counting via time.monotonic()
2. Idle pause (> 300s) via ctypes/win32 GetLastInputInfo and session lock (WTS_SESSION_LOCK)
3. Weekday/weekend limits, 7x48 matrix schedule (336 chars), and category budgets
4. 10m/5m/1m warnings and 60-second grace period (GRACE_PERIOD_60S)
5. 3-layer anti-clock tampering (monotonic, local wall clock SQLite, server_utc drift)
6. ADR-01 Graded Fail-Open after N=7 days of offline disconnection
"""
import ctypes
from ctypes import wintypes
import time
import json
import logging
import threading
from datetime import datetime, timezone, date, timedelta, tzinfo
from typing import Optional, Dict, Any, Tuple, Iterable, Callable

from agent.core.policy_verifier import policy_field

logger = logging.getLogger("OGK.ScreenTime")

_IS_WINDOWS = ctypes.sizeof(ctypes.c_void_p) is not None and hasattr(ctypes, "windll")


# A wall-clock jump larger than this (compared with the elapsed-time clock) is treated
# as the clock being changed by hand rather than NTP slewing.
CLOCK_JUMP_THRESHOLD_SEC = 60.0
# Subject used for the event logged when the system clock is changed by hand
CLOCK_TAMPER_SUBJECT = "clock_tamper"


def elapsed_clock_sec() -> float:
    """Seconds since boot that keep running while the machine sleeps and are immune to
    changes of the wall clock. GetTickCount64 includes sleep/hibernate time, so a laptop
    waking up next morning is not mistaken for a manual clock change."""
    if _IS_WINDOWS:
        try:
            fn = ctypes.windll.kernel32.GetTickCount64
            fn.restype = ctypes.c_ulonglong
            return fn() / 1000.0
        except Exception:
            pass
    return time.monotonic()


def current_boot_id() -> Optional[str]:
    """Best-effort marker for recognizing the same OS boot on agent restart."""
    if _IS_WINDOWS:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System") as key:
                return str(winreg.QueryInfoKey(key)[2])
        except Exception:
            pass
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _parse_utc_iso(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("dwTime", wintypes.DWORD),
    ]


def get_system_idle_seconds() -> float:
    """Returns number of seconds since last user input on Windows via ctypes GetLastInputInfo."""
    if _IS_WINDOWS and hasattr(ctypes.windll, "user32"):
        try:
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            lii = LASTINPUTINFO()
            lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
            if user32.GetLastInputInfo(ctypes.byref(lii)):
                kernel32.GetTickCount.restype = wintypes.DWORD
                current_tick = int(kernel32.GetTickCount()) & 0xFFFFFFFF
                last_input_tick = int(lii.dwTime) & 0xFFFFFFFF
                diff = (current_tick - last_input_tick) & 0xFFFFFFFF
                return max(0.0, diff / 1000.0)
        except Exception as e:
            logger.debug("GetLastInputInfo failed: %s", e)
    return 0.0


class ScreenTimeManager:
    """Manages active screen time, schedule matrix evaluation, and anti-tampering logic."""

    def __init__(
        self,
        db=None,
        mock_idle_fn: Optional[Callable[[], float]] = None,
        wall_utc_fn: Optional[Callable[[], datetime]] = None,
        elapsed_fn: Optional[Callable[[], float]] = None,
        monotonic_fn: Optional[Callable[[], float]] = None,
        boot_id_fn: Optional[Callable[[], Optional[str]]] = None,
        local_tz: Optional[tzinfo] = None,
    ):
        self._lock = threading.RLock()
        self.db = db
        self.mock_idle_fn = mock_idle_fn
        self._wall_utc_fn = wall_utc_fn or (lambda: datetime.now(timezone.utc))
        self._elapsed_fn = elapsed_fn or elapsed_clock_sec
        self._monotonic_fn = monotonic_fn or time.monotonic
        self._boot_id_fn = boot_id_fn or current_boot_id
        self._local_tz = local_tz

        # Monotonic and wall clock tracking (Layer 1 & Layer 2)
        self.clock_tampered_flag: bool = False
        # Layer 1b: wall clock vs elapsed clock. wall_offset_sec = local wall - trusted time.
        # Every manual jump is folded into the offset so day rollover, weekday/weekend and
        # the 7x48 schedule keep using the real time even after the clock was moved.
        self.wall_offset_sec: float = 0.0
        self._last_wall_ts: float = self._wall_ts()
        self._last_elapsed: float = self._elapsed()
        self._boot_id: Optional[str] = self._boot_id_fn()
        self.last_monotonic: float = self._monotonic()
        now_utc_iso = self._wall_utc().isoformat()
        self.last_wall_clock_utc: str = now_utc_iso
        self.tamper_events_pending: int = 0

        # Runtime state
        self.current_date_str = self.trusted_now().date().isoformat()
        self.used_total_sec: int = 0
        self.category_used_sec: Dict[str, int] = {}
        self.bonus_sec: int = 0
        self.parent_pause_until_monotonic: float = 0.0
        self._carry_sec: float = 0.0  # fractions of a second not yet added to the counters
        self.controls_paused_until_monotonic: float = 0.0

        # Server sync tracking for ADR-01 (N = 7 days)
        self.last_server_sync_utc: Optional[str] = now_utc_iso

        # Session lock state
        self.is_session_locked: bool = False
        # Idle seconds reported by OGK-Tray from the child's session: a service in session 0
        # cannot read the user's last input itself. (idle_sec, elapsed_clock at report)
        self._reported_idle: Optional[Tuple[float, float]] = None
        self.manual_lock_active: bool = False

        # Warning trigger flags (per day)
        self.warned_10m: bool = False
        self.warned_5m: bool = False
        self.warned_1m: bool = False

        # Grace period (60 seconds)
        self.grace_period_start_monotonic: Optional[float] = None
        self.grace_period_duration_sec: int = 60

        # Load persisted state and restore trusted clock anchor if db provided
        if self.db:
            self._load_state_from_db()

    # ------------------------------------------------------------------ trusted time
    def _wall_utc(self) -> datetime:
        dt = self._wall_utc_fn()
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def _wall_ts(self) -> float:
        return self._wall_utc().timestamp()

    def _elapsed(self) -> float:
        return float(self._elapsed_fn())

    def _monotonic(self) -> float:
        return float(self._monotonic_fn())

    def trusted_utc(self) -> datetime:
        """UTC time corrected for any manual clock change detected or restored from agent.db."""
        return self._wall_utc() - timedelta(seconds=self.wall_offset_sec)

    def trusted_now(self) -> datetime:
        """Local time corrected for any manual clock change detected so far."""
        return self.trusted_utc().astimezone(self._local_tz).replace(tzinfo=None)

    def _flag_tamper(self) -> None:
        """Raises the tamper flag and queues one tamper event for the service to log."""
        self.clock_tampered_flag = True
        self.tamper_events_pending += 1

    def pop_tamper_event(self) -> bool:
        """True once per batch of detected clock changes, so the service logs one event."""
        if self.tamper_events_pending > 0:
            self.tamper_events_pending = 0
            return True
        return False

    def _detect_wall_clock_jump(self) -> None:
        """Compares how far the wall clock moved with how far the elapsed clock moved.
        A difference above the threshold (forwards OR backwards) is a manual change."""
        now_wall = self._wall_ts()
        now_el = self._elapsed()
        jump = (now_wall - self._last_wall_ts) - (now_el - self._last_elapsed)
        self._last_wall_ts = now_wall
        self._last_elapsed = now_el
        if abs(jump) > CLOCK_JUMP_THRESHOLD_SEC:
            self.wall_offset_sec += jump
            self._flag_tamper()
            logger.warning(
                "System clock changed by %+.0fs without matching elapsed time: ignoring it "
                "(trusted offset now %+.0fs).", jump, self.wall_offset_sec)

    def _load_state_from_db(self) -> None:
        """Restores trusted clock offset, server sync watermark, manual lock, and daily usage
        from agent.db across both same-boot agent restarts and full PC reboots."""
        now_utc = self._wall_utc()
        now_elapsed = self._elapsed()

        latest = self.db.get_latest_daily_usage() if hasattr(self.db, "get_latest_daily_usage") else None
        if latest is None:
            latest = self.db.get_daily_usage(self.current_date_str)

        # 1. Restore server sync watermark (including fallback for pre-migration legacy DBs)
        sync_ts = (latest or {}).get("last_server_sync_utc")
        if not sync_ts and hasattr(self.db, "get_last_server_sync_fallback"):
            sync_ts = self.db.get_last_server_sync_fallback()
        if sync_ts:
            self.last_server_sync_utc = sync_ts

        # 2. Restore manual lock & trusted time anchor from the newest persisted state
        if latest:
            self.manual_lock_active = bool(latest.get("manual_lock_active"))
            saved_offset = float(latest.get("wall_offset_sec") or 0.0)
            latest_wall_dt = _parse_utc_iso(latest.get("last_wall_clock_utc"))
            saved_trusted_dt = _parse_utc_iso(latest.get("last_trusted_utc"))
            if saved_trusted_dt is None and latest_wall_dt is not None:
                saved_trusted_dt = latest_wall_dt - timedelta(seconds=saved_offset)

            if latest_wall_dt is not None and now_utc < latest_wall_dt - timedelta(seconds=CLOCK_JUMP_THRESHOLD_SEC):
                self._flag_tamper()

            saved_boot = latest.get("last_boot_id")
            saved_elapsed = latest.get("last_elapsed_sec")
            same_boot = (
                saved_boot is not None
                and self._boot_id is not None
                and saved_boot == self._boot_id
                and saved_elapsed is not None
                and now_elapsed >= float(saved_elapsed)
            )

            if same_boot and saved_trusted_dt is not None:
                delta_elapsed = now_elapsed - float(saved_elapsed)
                expected_trusted_dt = saved_trusted_dt + timedelta(seconds=delta_elapsed)
                implied_offset = (now_utc - expected_trusted_dt).total_seconds()
                if abs(implied_offset - saved_offset) > CLOCK_JUMP_THRESHOLD_SEC:
                    self.wall_offset_sec = implied_offset
                    self._flag_tamper()
                    logger.warning(
                        "Clock jump of %+.0fs detected while agent was stopped (same boot); "
                        "restored trusted offset %+.0fs.",
                        implied_offset - saved_offset,
                        self.wall_offset_sec,
                    )
                else:
                    self.wall_offset_sec = saved_offset
            elif saved_trusted_dt is not None:
                # Across boots the wall clock cannot distinguish downtime from a clock
                # change. Keep the saved anchor until measured time or a server sync advances it.
                self.wall_offset_sec = (now_utc - saved_trusted_dt).total_seconds()
            else:
                self.wall_offset_sec = saved_offset

            self._last_wall_ts = now_utc.timestamp()
            self._last_elapsed = now_elapsed

        # 3. Resolve the trusted calendar day and load its accumulated usage
        trusted_today = self.trusted_now().date().isoformat()
        if latest and latest.get("date_local") and trusted_today < latest["date_local"]:
            logger.warning(
                "Cross-reboot calendar rollback detected (latest=%s, trusted_today=%s). Keeping latest date.",
                latest["date_local"],
                trusted_today,
            )
            self._flag_tamper()
            trusted_today = latest["date_local"]

        self.current_date_str = trusted_today
        row = self.db.get_daily_usage(trusted_today)

        if row:
            self.used_total_sec = row.get("used_total_sec", 0)
            self.bonus_sec = int(row.get("bonus_sec", 0) or 0)
            cat_json = row.get("category_used_json", "{}")
            try:
                self.category_used_sec = json.loads(cat_json) if isinstance(cat_json, str) else cat_json
            except Exception:
                self.category_used_sec = {}
            row_wall = row.get("last_wall_clock_utc")
            if row_wall:
                self.last_wall_clock_utc = row_wall

        # Never lower the high-water wall clock watermark across rows
        if latest and latest.get("last_wall_clock_utc"):
            latest_wm = _parse_utc_iso(latest["last_wall_clock_utc"])
            curr_wm = _parse_utc_iso(self.last_wall_clock_utc)
            if latest_wm and (curr_wm is None or latest_wm > curr_wm):
                self.last_wall_clock_utc = latest["last_wall_clock_utc"]

        if latest is not None:
            self._persist_state_to_db()

    def _persist_state_to_db(self) -> None:
        """Saves current state and trusted clock anchor to agent.db."""
        if self.db:
            kwargs: Dict[str, Any] = {
                "date_local": self.current_date_str,
                "used_total_sec": self.used_total_sec,
                "category_used_json": json.dumps(self.category_used_sec),
                "last_monotonic_sec": self.last_monotonic,
                "last_wall_clock_utc": self.last_wall_clock_utc,
                "bonus_sec": self.bonus_sec,
                "manual_lock_active": self.manual_lock_active,
                "last_server_sync_utc": self.last_server_sync_utc,
            }
            try:
                self.db.save_daily_usage(
                    **kwargs,
                    wall_offset_sec=self.wall_offset_sec,
                    last_trusted_utc=self.trusted_utc().isoformat(),
                    last_elapsed_sec=self._elapsed(),
                    last_boot_id=self._boot_id,
                )
            except TypeError:
                # Backward compatibility with custom/legacy DB doubles accepting fewer arguments
                self.db.save_daily_usage(**kwargs)

    def _check_day_rollover(self) -> None:
        """Resets counters when the (trusted) local calendar day changes at midnight.
        Moving the clock forwards to tomorrow or backwards never resets the quota: the
        jump is detected and folded into wall_offset_sec first, and the day only moves on."""
        self._detect_wall_clock_jump()
        today = self.trusted_now().date().isoformat()
        if today == self.current_date_str:
            return
        if today < self.current_date_str:
            # Calendar went backwards (e.g. clock set back while powered off): never re-open a day
            if not self.clock_tampered_flag:
                logger.warning("Clock wound backwards! Day %s -> %s. Rejecting rollover.", self.current_date_str, today)
                self._flag_tamper()
            return

        # Layer 2 check across reboots: did wall clock go backwards versus the last saved value?
        now_dt = self._wall_utc()
        try:
            last_dt = _parse_utc_iso(self.last_wall_clock_utc)
            if last_dt is not None and now_dt < last_dt - timedelta(seconds=CLOCK_JUMP_THRESHOLD_SEC) and self.wall_offset_sec >= 0:
                logger.warning("Clock wound backwards! Last: %s, Current: %s. Rejecting rollover.", self.last_wall_clock_utc, now_dt.isoformat())
                self._flag_tamper()
                return
        except Exception:
            pass

        logger.info("Day rollover detected: %s -> %s. Resetting counters.", self.current_date_str, today)
        self.current_date_str = today
        self.used_total_sec = 0
        self.category_used_sec = {}
        self.bonus_sec = 0
        self.warned_10m = False
        self.warned_5m = False
        self.warned_1m = False
        self.grace_period_start_monotonic = None
        self._persist_state_to_db()

    def report_user_activity(self, idle_sec: Optional[float], session_locked: Optional[bool]) -> None:
        """Called with what OGK-Tray observed in the interactive session (every ~2s)."""
        if idle_sec is not None:
            try:
                self._reported_idle = (max(0.0, float(idle_sec)), self._elapsed())
            except (TypeError, ValueError):
                pass
        if session_locked is not None:
            self.set_session_lock(bool(session_locked))

    def get_idle_seconds(self) -> float:
        """Idle seconds: mock (tests) > fresh report from the Tray > local system API."""
        if self.mock_idle_fn:
            return self.mock_idle_fn()
        if self._reported_idle is not None:
            idle, at = self._reported_idle
            age = self._elapsed() - at
            if 0 <= age <= 15.0:
                return idle + age
        return get_system_idle_seconds()

    def record_server_sync(self, server_utc_iso: Optional[str] = None) -> None:
        """Records timestamp of successful server synchronization (heartbeat/policy)."""
        with self._lock:
            self.last_server_sync_utc = server_utc_iso or self.trusted_utc().isoformat()
            self._persist_state_to_db()

    def is_graded_fail_open(self) -> bool:
        """
        Evaluates ADR-01: Graded Fail-Open after N = 7 days of lost connection.
        Uses trusted (wall_offset_sec-corrected) UTC time so advancing the PC clock
        forward by 7+ days cannot bypass screen-time or schedule locks.
        """
        with self._lock:
            if not self.last_server_sync_utc:
                return False
            try:
                self._detect_wall_clock_jump()
                last_sync_dt = _parse_utc_iso(self.last_server_sync_utc)
                if last_sync_dt is None:
                    return False
                trusted_utc = self.trusted_utc()
                offline_duration = (trusted_utc - last_sync_dt).total_seconds()
                return offline_duration >= 7 * 86400  # 7 days
            except Exception:
                return False

    def tick(self, active_category: Optional[str] = None,
             active_categories: Optional[Iterable[str]] = None) -> None:
        """
        Advances the screen-time engine by the delta since last tick (M6, FR-F1-03).
        Enforces 3-layer anti-tampering:
        1. time.monotonic() delta
        2. SQLite last_wall_clock_utc monotonic high-water rollback check
        3. Idle > 300s pause and Session Lock pause
        """
        with self._lock:
            self._check_day_rollover()

            now_mono = self._monotonic()
            delta_t = now_mono - self.last_monotonic
            self.last_monotonic = now_mono

            curr_dt = self._wall_utc()
            now_utc = curr_dt.isoformat()

            # Layer 2 check: detect backwards wall clock change and NEVER lower the watermark
            advance_watermark = True
            try:
                last_dt = _parse_utc_iso(self.last_wall_clock_utc)
                if last_dt is not None:
                    if curr_dt < last_dt - timedelta(seconds=CLOCK_JUMP_THRESHOLD_SEC):
                        self._flag_tamper()
                        advance_watermark = False
                        logger.warning("Wall clock backwards jump detected! Last: %s, Current: %s", self.last_wall_clock_utc, now_utc)
                    elif curr_dt < last_dt:
                        advance_watermark = False
            except Exception:
                pass

            if advance_watermark:
                self.last_wall_clock_utc = now_utc

            if not (self.is_parent_paused() or self.is_session_locked or self.manual_lock_active):
                # Count only if active interaction within 5 minutes and reasonable step
                if 0 < delta_t <= 10.0 and self.get_idle_seconds() <= 300.0:
                    # Whole seconds only, but the remainder is kept: rounding every tick lost
                    # up to a third of the time whenever a tick took 1.4 s instead of 1 s
                    self._carry_sec += delta_t
                    add_sec = int(self._carry_sec)
                    self._carry_sec -= add_sec
                    if add_sec > 0:
                        self.used_total_sec += add_sec
                        cats = set(active_categories or ())
                        if active_category:
                            cats.add(active_category)
                        for cat in cats:
                            self.category_used_sec[cat] = self.category_used_sec.get(cat, 0) + add_sec

            # Also checkpoint trusted time while quota counting is paused or locked.
            self._persist_state_to_db()

    def is_parent_paused(self) -> bool:
        """Returns True if parent pause (2h) is active."""
        return self._monotonic() < self.parent_pause_until_monotonic

    def get_parent_pause_remaining_seconds(self) -> int:
        """Returns remaining seconds of parent pause, or 0 if not active."""
        rem = self.parent_pause_until_monotonic - self._monotonic()
        return max(0, int(round(rem)))

    def are_controls_paused(self) -> bool:
        """True during the parent's "Tạm nghỉ 2 giờ": app and website rules rest too."""
        return self._monotonic() < self.controls_paused_until_monotonic

    def activate_parent_pause(self, duration_sec: int = 7200, all_controls: bool = False) -> None:
        """Lifts the time limits for a while. all_controls is the parent pause of FR-F4-06
        (2 hours without any control); a plain unlock keeps app and website rules."""
        self.parent_pause_until_monotonic = self._monotonic() + duration_sec
        if all_controls:
            self.controls_paused_until_monotonic = self.parent_pause_until_monotonic
        logger.info("Parent pause activated for %d seconds", duration_sec)

    def cancel_parent_pause(self) -> None:
        """Cancels parent pause immediately."""
        self.parent_pause_until_monotonic = 0.0
        self.controls_paused_until_monotonic = 0.0

    def add_bonus_time(self, seconds: int) -> None:
        """Adds bonus screen time for tasks or parental reward."""
        with self._lock:
            self.bonus_sec += max(0, seconds)
            self._persist_state_to_db()
            logger.info("Added %d seconds bonus time. Total bonus: %d", seconds, self.bonus_sec)

    def grant_extra_time(self, policy: Dict[str, Any], seconds: int) -> None:
        """The parent gave the child more time (approved request, +15 minutes, offline PIN): the
        PC must really be usable for that long, whatever is locking it now."""
        matrix = policy_field(policy, "schedule_matrix_7x48", "schedule_matrix", default="")
        outside_schedule = not self.is_slot_allowed_by_matrix(matrix, self.trusted_now())
        if self.manual_lock_active or outside_schedule:
            # Extra quota would not lift these locks: open (or extend) a temporary window instead
            self.activate_parent_pause(self.get_parent_pause_remaining_seconds() + seconds)
            self.set_manual_lock(False)
        else:
            # Minutes already used beyond the limit must not eat up the extra time
            overtime = self.used_total_sec - self.get_daily_limit_seconds(policy)
            self.add_bonus_time(seconds + max(0, overtime))

    def set_session_lock(self, locked: bool) -> None:
        """Called when WTS_SESSION_LOCK or WTS_SESSION_UNLOCK is received."""
        with self._lock:
            self.is_session_locked = locked

    def set_manual_lock(self, locked: bool) -> None:
        """Called on LOCK_NOW / UNLOCK commands; persisted across restarts."""
        with self._lock:
            self.manual_lock_active = locked
            self._persist_state_to_db()

    @staticmethod
    def is_slot_allowed_by_matrix(schedule_matrix: str, check_dt: Optional[datetime] = None) -> bool:
        """
        Evaluates the 7x48 binary schedule matrix (FR-F1-02).
        Monday=0 ... Sunday=6.
        Each day has 48 half-hour slots (336 slots in total).
        """
        if not schedule_matrix or len(schedule_matrix) != 336:
            return True

        dt = check_dt or datetime.now()
        day_idx = dt.weekday()  # 0=Monday, 6=Sunday
        slot_idx = dt.hour * 2 + (1 if dt.minute >= 30 else 0)
        matrix_idx = day_idx * 48 + slot_idx

        if 0 <= matrix_idx < 336:
            return schedule_matrix[matrix_idx] == "1"
        return True

    def is_category_over_budget(self, category: str, policy: Dict[str, Any]) -> Tuple[bool, int, int]:
        """
        Checks if an application category has exceeded its daily budget (FR-F1-06).
        Returns (is_over_budget, used_seconds, limit_seconds).
        """
        # Canonical server field first, then legacy aliases
        budgets = policy_field(policy, "category_budgets_json", "category_budgets", "category_quotas", default={})
        if isinstance(budgets, str):
            try:
                budgets = json.loads(budgets)
            except Exception:
                budgets = {}
        if not isinstance(budgets, dict):
            budgets = {}

        if category not in budgets:
            return False, self.category_used_sec.get(category, 0), 0

        used_sec = self.category_used_sec.get(category, 0)
        try:
            limit_min = int(budgets[category])
        except (TypeError, ValueError):
            return False, used_sec, 0
        if limit_min < 0:
            # Negative budget (-1) means "no limit" for this category (e.g. education)
            return False, used_sec, -1
        limit_sec = limit_min * 60
        return used_sec >= limit_sec, used_sec, limit_sec

    def get_daily_limit_seconds(self, policy: Dict[str, Any], check_dt: Optional[datetime] = None) -> int:
        """Calculates total allowed seconds for today (weekday vs weekend + bonus)."""
        dt = check_dt or self.trusted_now()
        is_weekend = dt.weekday() in (5, 6)  # Saturday, Sunday

        if is_weekend:
            limit_min = policy_field(policy, "daily_limit_weekend_min", "daily_limit_minutes_weekend", default=120)
        else:
            limit_min = policy_field(policy, "daily_limit_weekday_min", "daily_limit_minutes_weekday", default=120)
        return (limit_min * 60) + self.bonus_sec

    def get_remaining_seconds(self, policy: Dict[str, Any], check_dt: Optional[datetime] = None) -> int:
        """Returns remaining screen time in seconds. Can be negative if overtime."""
        if self.is_parent_paused():
            return 999999  # Unlimited while parent paused

        total_allowed = self.get_daily_limit_seconds(policy, check_dt)
        remaining = total_allowed - self.used_total_sec
        return remaining

    def evaluate_lock_status(self, policy: Dict[str, Any], check_dt: Optional[datetime] = None) -> Tuple[bool, str, Optional[str]]:
        """
        Evaluates current lock status and pending warnings (FR-F1-01, FR-F1-02, FR-F1-04, ADR-01).
        Returns:
            (is_locked: bool, reason: str, warning_type: Optional[str])
            where warning_type can be 'warn_10m', 'warn_5m', 'warn_1m', 'GRACE_PERIOD_60S', or None.
        """
        # 1. Check parent pause override
        if self.is_parent_paused():
            return False, "PARENT_PAUSED", None

        # 2. Check manual lock command
        if self.manual_lock_active:
            return True, "MANUAL_LOCK", None

        # 3. Check ADR-01: Graded Fail-Open after 7 days offline
        if self.is_graded_fail_open():
            logger.info("ADR-01 Active: Over 7 days offline, Graded Fail-Open mode enabled.")
            # Do NOT hard lock machine, allow educational tools
            return False, "GRADED_FAIL_OPEN", "OFFLINE_OVER_7_DAYS"

        # 4. Check weekly 7x48 matrix schedule
        matrix = policy_field(policy, "schedule_matrix_7x48", "schedule_matrix", default="")
        if not self.is_slot_allowed_by_matrix(matrix, check_dt or self.trusted_now()):
            return True, "OUTSIDE_ALLOWED_SCHEDULE", None

        # 5. Check daily total screen time quota
        remaining = self.get_remaining_seconds(policy, check_dt)

        # Warning triggers
        warning = None
        if 540 < remaining <= 600 and not self.warned_10m:
            self.warned_10m = True
            warning = "warn_10m"
        elif 240 < remaining <= 300 and not self.warned_5m:
            self.warned_5m = True
            warning = "warn_5m"
        elif 0 < remaining <= 60 and not self.warned_1m:
            self.warned_1m = True
            warning = "warn_1m"

        # Quota reached: 60-second grace period handling (GRACE_PERIOD_60S)
        if remaining <= 0:
            now_mono = self._monotonic()
            if self.grace_period_start_monotonic is None:
                self.grace_period_start_monotonic = now_mono
                return False, "GRACE_PERIOD", "GRACE_PERIOD_60S"

            elapsed_grace = now_mono - self.grace_period_start_monotonic
            if elapsed_grace < self.grace_period_duration_sec:
                # Still within 60s grace
                return False, "GRACE_PERIOD", "GRACE_PERIOD_60S"
            else:
                # Grace period expired -> hard lock
                return True, "DAILY_LIMIT_REACHED", None

        # Quota available again (e.g. bonus time granted): a later expiry gets a fresh 60s grace
        self.grace_period_start_monotonic = None
        return False, "ALLOWED", warning

    def verify_clock_drift(self, server_utc_iso: str) -> Tuple[float, bool]:
        """
        Layer 3: Verifies clock drift between agent local wall clock and server_utc (M6).
        Returns (drift_sec, is_tampered_or_drifted_exceeding_120s).
        """
        with self._lock:
            try:
                server_dt = _parse_utc_iso(server_utc_iso)
                if server_dt is None:
                    raise ValueError(f"Invalid server_utc_iso: {server_utc_iso!r}")
                local_dt = self._wall_utc()
                signed_drift = (local_dt - server_dt).total_seconds()
                drift_sec = abs(signed_drift)
                is_tampered = drift_sec > 120.0
                if is_tampered:
                    self._flag_tamper()
                    logger.warning("Layer 3: Clock drift exceeded 120s! Drift: %.2fs", drift_sec)
                # The server is authoritative: trusted time follows it from now on
                self.wall_offset_sec = signed_drift if is_tampered else 0.0
                self._last_wall_ts = local_dt.timestamp()
                self._last_elapsed = self._elapsed()

                auth_today = self.trusted_now().date().isoformat()
                prev_date = self.current_date_str
                if prev_date != auth_today:
                    existing = self.db.get_daily_usage(auth_today) if self.db else None
                    self.current_date_str = auth_today
                    if existing:
                        self.used_total_sec = max(self.used_total_sec, int(existing.get("used_total_sec", 0) or 0))
                        self.bonus_sec = int(existing.get("bonus_sec", self.bonus_sec) or 0)
                        raw_cat = existing.get("category_used_json", "{}")
                        try:
                            parsed_cat = json.loads(raw_cat) if isinstance(raw_cat, str) else raw_cat
                        except Exception:
                            parsed_cat = {}
                        if isinstance(parsed_cat, dict):
                            for k, val in parsed_cat.items():
                                self.category_used_sec[k] = max(self.category_used_sec.get(k, 0), int(val or 0))
                    elif auth_today > prev_date:
                        self.used_total_sec = 0
                        self.category_used_sec = {}
                        self.bonus_sec = 0
                        self.warned_10m = False
                        self.warned_5m = False
                        self.warned_1m = False
                        self.grace_period_start_monotonic = None

                self.record_server_sync(server_utc_iso)
                return drift_sec, is_tampered
            except Exception as e:
                logger.error("Error verifying clock drift: %s", e)
                return 0.0, False

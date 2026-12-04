"""Fake-clock tests for ScreenTimeManager trusted-time recovery across agent and PC restarts.

Covers:
1. Forward clock jump persisted across full PC reboot (quota preserved, 7-day ADR-01 not tripped early,
   and still activates after 7 genuine offline days).
2. Clock jump while the agent is stopped within the same OS boot (detected via elapsed boot clock).
3. Backward CMOS/BIOS clock rewind across reboot (trusted_now() enforces 7x48 schedule and rolls over
   at true midnight without freezing).
4. Backward compatibility with legacy agent.db schemas (5-column daily_usage_state without new columns,
   preserving quota and offline age from cached_policy / legacy rows).
"""
import os
import sqlite3
from datetime import datetime, timedelta, timezone

os.environ["OGK_TESTING"] = "1"

from agent.core.agent_db import AgentDatabase
from agent.core.screen_time import ScreenTimeManager

VN_TZ = timezone(timedelta(hours=7))


class FakeClock:
    """Deterministic fake clock driving wall UTC, boot-elapsed, monotonic, and boot session ID
    without touching the real system clock."""

    def __init__(
        self,
        wall_utc: datetime,
        elapsed_sec: float = 100.0,
        monotonic_sec: float = 100.0,
        boot_id: str = "boot-1",
    ):
        self.wall_utc = wall_utc
        self.elapsed_sec = elapsed_sec
        self.monotonic_sec = monotonic_sec
        self.boot_id = boot_id

    def advance_real(self, seconds: float) -> None:
        """Real time passes: wall clock, boot elapsed, and monotonic all advance together."""
        self.wall_utc += timedelta(seconds=seconds)
        self.elapsed_sec += seconds
        self.monotonic_sec += seconds

    def shift_wall_clock(self, seconds: float) -> None:
        """Manual clock tamper: only the wall clock moves; boot elapsed and monotonic do not."""
        self.wall_utc += timedelta(seconds=seconds)

    def reboot(self, downtime_real_sec: float = 60.0, new_boot_id: str = "boot-2",
               post_boot_uptime_sec: float = 12.0, bios_clock_shift_sec: float = 0.0) -> None:
        """Simulates a full PC reboot: real downtime + post-boot uptime pass on the CMOS clock
        (plus any BIOS tamper), while elapsed/monotonic reset to post_boot_uptime_sec."""
        self.wall_utc += timedelta(seconds=downtime_real_sec + post_boot_uptime_sec + bios_clock_shift_sec)
        self.elapsed_sec = post_boot_uptime_sec
        self.monotonic_sec = post_boot_uptime_sec
        self.boot_id = new_boot_id

    def make_manager(self, db: AgentDatabase, idle_sec: float = 0.0) -> ScreenTimeManager:
        return ScreenTimeManager(
            db=db,
            mock_idle_fn=lambda: idle_sec,
            wall_utc_fn=lambda: self.wall_utc,
            elapsed_fn=lambda: self.elapsed_sec,
            monotonic_fn=lambda: self.monotonic_sec,
            boot_id_fn=lambda: self.boot_id,
            local_tz=VN_TZ,
        )


def test_forward_clock_jump_persists_across_reboot_preserving_quota_and_7d_offline_rule(tmp_path):
    db_path = tmp_path / "agent.db"
    # 2026-12-05 14:00 UTC == 2026-12-05 21:00 UTC+7
    clock = FakeClock(datetime(2026, 12, 5, 14, 0, 0, tzinfo=timezone.utc))

    mgr = clock.make_manager(AgentDatabase(db_path))
    mgr.record_server_sync(clock.wall_utc.isoformat())

    # Accumulate 45 minutes (2700s total, 1200s gaming) in 5s steps
    for i in range(540):
        clock.advance_real(5.0)
        cats = {"gaming"} if i < 240 else set()
        mgr.tick(active_categories=cats)

    assert mgr.used_total_sec == 2700
    assert mgr.category_used_sec["gaming"] == 1200

    # Child jumps the PC clock forward by +8 days while running
    clock.shift_wall_clock(8 * 86400.0)
    clock.advance_real(2.0)
    mgr.tick()
    assert mgr.clock_tampered_flag is True
    assert mgr.is_graded_fail_open() is False

    # Child reboots the PC while offline (hoping to get a new day's quota or 7-day fail-open)
    clock.reboot(downtime_real_sec=45.0, new_boot_id="boot-2", post_boot_uptime_sec=15.0)
    mgr_after_reboot = clock.make_manager(AgentDatabase(db_path))

    assert mgr_after_reboot.current_date_str == "2026-12-05"
    assert mgr_after_reboot.used_total_sec >= 2700
    assert mgr_after_reboot.category_used_sec["gaming"] == 1200
    assert mgr_after_reboot.is_graded_fail_open() is False

    # The agent checkpoints the measured offline time even when the session is locked.
    mgr_after_reboot.set_session_lock(True)
    clock.advance_real(6 * 86400.0 + 23 * 3600.0 + 30 * 60.0)
    mgr_after_reboot.tick()
    clock.reboot(downtime_real_sec=60.0, new_boot_id="boot-3", post_boot_uptime_sec=10.0)
    mgr_day7 = clock.make_manager(AgentDatabase(db_path))
    assert mgr_day7.is_graded_fail_open() is True


def test_restart_keeps_trusted_day_until_time_can_be_verified(tmp_path):
    db = AgentDatabase(tmp_path / "offline_restart.db")
    clock = FakeClock(datetime(2026, 12, 5, 14, 0, tzinfo=timezone.utc))
    mgr = clock.make_manager(db)
    mgr.used_total_sec = 1200
    mgr.record_server_sync()

    clock.reboot(bios_clock_shift_sec=8 * 86400.0)
    restored = clock.make_manager(db)
    assert restored.current_date_str == "2026-12-05"
    assert restored.used_total_sec == 1200
    assert not restored.is_graded_fail_open()

    restored.verify_clock_drift("2026-12-06T14:00:00Z")
    assert restored.current_date_str == "2026-12-06"
    assert restored.used_total_sec == 0


def test_clock_jump_while_agent_stopped_same_boot_detected_via_elapsed_clock(tmp_path):
    db_path = tmp_path / "same_boot.db"
    # Friday 2026-12-04 13:00 UTC == Friday 2026-12-04 20:00 UTC+7 (weekday)
    clock = FakeClock(datetime(2026, 12, 4, 13, 0, 0, tzinfo=timezone.utc), boot_id="boot-same")

    mgr = clock.make_manager(AgentDatabase(db_path))
    mgr.used_total_sec = 3595
    clock.advance_real(5.0)
    mgr.tick()
    assert mgr.used_total_sec == 3600
    assert mgr.wall_offset_sec == 0.0

    # Agent is stopped for 30s of real time (same boot!), and wall clock is pushed +2 days to Sunday
    clock.advance_real(30.0)
    clock.shift_wall_clock(2 * 86400.0)

    mgr_restarted = clock.make_manager(AgentDatabase(db_path))
    assert mgr_restarted.clock_tampered_flag is True
    assert abs(mgr_restarted.wall_offset_sec - 2 * 86400.0) <= 2.0
    assert mgr_restarted.current_date_str == "2026-12-04"
    assert mgr_restarted.used_total_sec == 3600

    policy = {"daily_limit_weekday_min": 60, "daily_limit_weekend_min": 180, "schedule_matrix": "1" * 336}
    assert mgr_restarted.get_remaining_seconds(policy) == 0


def test_backward_clock_rewind_across_reboot_enforces_schedule_and_true_midnight_rollover(tmp_path):
    db_path = tmp_path / "rewind_reboot.db"
    # Saturday 2026-12-05 15:10 UTC == Saturday 2026-12-05 22:10 UTC+7 (slot 44 = bedtime)
    clock = FakeClock(datetime(2026, 12, 5, 15, 10, 0, tzinfo=timezone.utc), boot_id="boot-1")

    mgr = clock.make_manager(AgentDatabase(db_path))
    mgr.used_total_sec = 1500
    clock.advance_real(5.0)
    mgr.tick()

    # Reboot into BIOS and rewind CMOS clock backwards by 5 hours (looks like 17:11 local, slot 34)
    clock.reboot(
        downtime_real_sec=30.0,
        new_boot_id="boot-2",
        post_boot_uptime_sec=15.0,
        bios_clock_shift_sec=-5 * 3600.0,
    )
    mgr_after_bios = clock.make_manager(AgentDatabase(db_path))
    assert mgr_after_bios.clock_tampered_flag is True
    assert mgr_after_bios.used_total_sec == 1505
    assert mgr_after_bios.trusted_now().hour == 22

    # Schedule blocks Saturday 22:00-22:30 (day 5, slot 44 -> index 5*48 + 44 = 284), allows 17:00
    blocked_idx = 5 * 48 + 44
    matrix = "1" * blocked_idx + "0" + "1" * (335 - blocked_idx)
    policy = {"daily_limit_weekday_min": 600, "daily_limit_weekend_min": 600, "schedule_matrix": matrix}
    locked, reason, _ = mgr_after_bios.evaluate_lock_status(policy)
    assert locked is True and reason == "OUTSIDE_ALLOWED_SCHEDULE"

    # Advance 2 hours of real time -> true local time crosses midnight into Sunday 2026-12-06 00:11,
    # even though the rewound CMOS clock still says Saturday 19:11!
    clock.advance_real(2 * 3600.0)
    mgr_after_bios.tick()
    assert mgr_after_bios.current_date_str == "2026-12-06"
    assert mgr_after_bios.used_total_sec == 0


def test_legacy_agent_db_without_new_columns_preserves_quota_and_offline_age(tmp_path):
    db_path = tmp_path / "legacy.db"
    now_utc = datetime(2026, 12, 5, 14, 0, 0, tzinfo=timezone.utc)
    six_days_ago_utc = now_utc - timedelta(days=6)

    # Create a pre-migration legacy database with only the original 5 daily_usage_state columns
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE cached_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                signature TEXT NOT NULL,
                fetched_at_utc TEXT NOT NULL
            );
        """)
        conn.execute(
            "INSERT INTO cached_policy VALUES (1, 1, '{}', 'sig', ?);",
            (six_days_ago_utc.isoformat(),),
        )
        conn.execute("""
            CREATE TABLE daily_usage_state (
                date_local TEXT PRIMARY KEY,
                used_total_sec INTEGER NOT NULL DEFAULT 0,
                category_used_json TEXT NOT NULL DEFAULT '{}',
                last_monotonic_sec REAL NOT NULL DEFAULT 0.0,
                last_wall_clock_utc TEXT NOT NULL
            );
        """)
        conn.execute(
            "INSERT INTO daily_usage_state VALUES (?, ?, ?, ?, ?);",
            ("2026-12-05", 2400, '{"gaming": 600}', 50.0, (now_utc - timedelta(minutes=10)).isoformat()),
        )

    clock = FakeClock(now_utc, boot_id="boot-legacy-1")
    mgr = clock.make_manager(AgentDatabase(db_path))

    assert mgr.used_total_sec == 2400
    assert mgr.category_used_sec == {"gaming": 600}
    # 6 days offline (< 7 days): must NOT wipe offline age to 0, and must NOT fail-open early
    assert mgr.is_graded_fail_open() is False

    # Checkpoint 25 additional measured hours, then confirm they survive a reboot.
    clock.advance_real(25 * 3600.0)
    mgr.tick()
    clock.reboot(downtime_real_sec=30.0, new_boot_id="boot-legacy-2", post_boot_uptime_sec=10.0)
    mgr_day7 = clock.make_manager(AgentDatabase(db_path))
    assert mgr_day7.is_graded_fail_open() is True


def test_server_clock_drift_reconciles_authoritative_day_across_midnight(tmp_path):
    # Case A: Fresh boot with BIOS clock 1 day behind (2026-12-04), then server proves it is 2026-12-05
    db_behind = AgentDatabase(tmp_path / "behind.db")
    clock_behind = FakeClock(datetime(2026, 12, 4, 14, 0, 0, tzinfo=timezone.utc))
    mgr_behind = clock_behind.make_manager(db_behind)
    mgr_behind.used_total_sec = 1200
    mgr_behind.category_used_sec = {"gaming": 600}
    assert mgr_behind.current_date_str == "2026-12-04"

    mgr_behind.verify_clock_drift("2026-12-05T14:00:00+00:00")
    assert mgr_behind.current_date_str == "2026-12-05"
    assert mgr_behind.used_total_sec == 0
    assert mgr_behind.category_used_sec == {}

    # Case B: DB has real 2026-12-05 usage (2100s), PC reboots with BIOS clock +3 days ahead (2026-12-08),
    # then server syncs 2026-12-05 -> reconciles back to 2026-12-05 and keeps the 2100s quota!
    db_ahead_path = tmp_path / "ahead.db"
    db_ahead = AgentDatabase(db_ahead_path)
    db_ahead.save_daily_usage(
        date_local="2026-12-05",
        used_total_sec=2100,
        category_used_json='{"gaming": 900}',
        last_monotonic_sec=50.0,
        last_wall_clock_utc="2026-12-05T13:00:00+00:00",
    )
    clock_ahead = FakeClock(datetime(2026, 12, 8, 14, 0, 0, tzinfo=timezone.utc), boot_id="boot-bios-ahead")
    mgr_ahead = clock_ahead.make_manager(AgentDatabase(db_ahead_path))
    assert mgr_ahead.current_date_str == "2026-12-05"

    mgr_ahead.verify_clock_drift("2026-12-05T14:00:00+00:00")
    assert mgr_ahead.current_date_str == "2026-12-05"
    assert mgr_ahead.used_total_sec == 2100
    assert mgr_ahead.category_used_sec == {"gaming": 900}

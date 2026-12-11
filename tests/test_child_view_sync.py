"""Regression tests for Tray <-> Dashboard child-view sync, bonus time, and parent-pause display."""
from datetime import datetime, timedelta, timezone
import os
from starlette.requests import Request
from sqlalchemy.orm import sessionmaker

from agent.core.agent_db import AgentDatabase
from agent.core.app_controller import is_windows_component
from agent.core.screen_time import ScreenTimeManager
from agent.ui.tray_app import TrayApplication
from server.auth.security import get_password_hash
from server.models.base import Base
from server.models.child import Child
from server.models.database import create_ogk_engine
from server.models.device import Device
from server.models.event import Event
from server.models.policy import Policy
from server.models.user import User
from server.routers.heartbeat import LIVE_USAGE, apply_command_to_live_usage, handle_heartbeat
from server.routers.web import child_transparency_portal, parent_dashboard
from server.schemas.device import HeartbeatRequest
from server.schemas.event import format_utc_ts


def _fake_request(path: str) -> Request:
    return Request({
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    })


def test_tray_transparency_never_shows_16666_during_parent_pause(tmp_path):
    """Parent pause uses 999999 internally in get_remaining_seconds(); Tray must show
    a clear pause message and the real daily limit, never 16666 minutes."""
    db = AgentDatabase(str(tmp_path / "agent.db"))
    mgr = ScreenTimeManager(db=db)
    policy = {"daily_limit_weekday_min": 120, "daily_limit_weekend_min": 120}
    mgr.activate_parent_pause(7200)

    assert mgr.get_remaining_seconds(policy) == 999999
    pause_rem = mgr.get_parent_pause_remaining_seconds()
    assert 7100 <= pause_rem <= 7200

    tray = TrayApplication(ipc_client=None, headless=True)
    # Even if an older service passed remaining_sec=999999 while is_parent_paused=True,
    # Tray must still render cleanly without 16666.
    tray.apply_session_status({
        "used_total_sec": 0,
        "daily_limit_sec": mgr.get_daily_limit_seconds(policy),
        "bonus_sec": 0,
        "remaining_sec": 999999,
        "is_locked": False,
        "lock_reason": "PARENT_PAUSED",
        "is_parent_paused": True,
        "parent_pause_remaining_sec": pause_rem,
        "blocked_today": 0,
    })

    summary = tray.build_transparency_summary()
    assert "16666" not in summary["headline"]
    assert "16666" not in summary["subline"]
    assert "Bố mẹ đang tạm mở máy" in summary["headline"]
    assert summary["limit_min"] == 120
    assert summary["subline"] == "Em đã dùng 0 / 120 phút"
    assert "16666" not in tray.build_tooltip()
    assert "tạm mở" in tray.build_tooltip()


def test_tray_transparency_reflects_bonus_time_and_matches_dashboard_math():
    tray = TrayApplication(ipc_client=None, headless=True)
    tray.apply_session_status({
        "used_total_sec": 600,       # 10 min
        "daily_limit_sec": 8100,     # 120 + 15 = 135 min
        "bonus_sec": 900,            # +15 min
        "remaining_sec": 7500,       # 125 min
        "is_locked": False,
        "is_parent_paused": False,
        "blocked_today": 2,
    })

    summary = tray.build_transparency_summary()
    assert summary["used_min"] == 10
    assert summary["limit_min"] == 135
    assert summary["remain_min"] == 125
    assert summary["headline"] == "Em còn 2 giờ 5 phút hôm nay."
    assert summary["subline"] == "Em đã dùng 10 / 135 phút (gồm +15 phút thưởng)"
    assert summary["blocked_today"] == 2


def test_agent_db_today_summary_separates_usage_from_blocks(tmp_path):
    """Blocked 0-second apps/domains go to recent_blocks & blocked_today, not top_apps/top_domains."""
    db = AgentDatabase(str(tmp_path / "agent.db"))
    now_iso = datetime.now(timezone.utc).isoformat()
    db.enqueue_event("k1", now_iso, "dev1", "chd1", "app_stop", "code.exe", 180, "1")
    db.enqueue_event("k2", now_iso, "dev1", "chd1", "blocked_app", "widgetservice.exe", 0, "1")
    db.enqueue_event("k3", now_iso, "dev1", "chd1", "domain_query", "wikipedia.org", 0, "1")
    db.enqueue_event("k4", now_iso, "dev1", "chd1", "blocked_domain", "badsite.example", 0, "1")

    summary = db.get_today_usage_summary(limit=5)
    assert [a["subject"] for a in summary["top_apps"]] == ["code.exe"]
    assert [d["subject"] for d in summary["top_domains"]] == ["wikipedia.org"]
    assert summary["blocked_today"] == 2
    blocked_subjects = {b["subject"] for b in summary["recent_blocks"]}
    assert blocked_subjects == {"widgetservice.exe", "badsite.example"}


def test_windows_widgets_runtime_spared_as_windows_component():
    widget_path = (
        r"C:\Program Files\WindowsApps"
        r"\Microsoft.WidgetsPlatformRuntime_1.6.1.0_x64__8wekyb3d8bbwe\WidgetService.exe"
    )
    assert is_windows_component(widget_path) is True


def test_heartbeat_schema_remains_backward_compatible():
    """Older agents omitting bonus_sec/parent_paused must still validate cleanly."""
    req = HeartbeatRequest(
        used_sec=300,
        local_utc=datetime.now(timezone.utc).isoformat(),
        monotonic_sec=50.0,
        policy_version=1,
    )
    assert req.bonus_sec == 0
    assert req.parent_paused is False
    assert req.parent_pause_remaining_sec == 0


def test_dashboard_and_child_view_sync_bonus_pause_and_today_usage(tmp_path):
    """Heartbeat bonus/pause state and today's events appear consistently on /dashboard and /child-view."""
    os.environ["OGK_TESTING"] = "1"
    engine = create_ogk_engine(f"sqlite:///{tmp_path / 'sync.db'}")
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    LIVE_USAGE.clear()
    db = SessionLocal()
    try:
        parent = User(
            id="usr_sync_1",
            email="sync_parent@test.com",
            password_hash=get_password_hash("ParentPass123!"),
            role="parent",
        )
        child = Child(id="chd_sync_1", parent_id=parent.id, display_name="Bé Minh", age_group="6-11")
        policy = Policy(
            child_id=child.id,
            daily_limit_weekday_min=120,
            daily_limit_weekend_min=120,
            schedule_matrix_7x48="1" * 336,
            category_budgets_json="{}",
            app_rules_json="[]",
            domain_rules_json="[]",
            signature="test_sig",
            version=1,
        )
        device = Device(
            id="dev_sync_1",
            child_id=child.id,
            device_name="VM-MINH",
            fingerprint_hash="fp_sync_0123456789",
            token_revoked=0,
        )
        now_utc = datetime.now(timezone.utc)
        old_utc = now_utc - timedelta(days=3)
        events = [
            Event(
                idempotency_key="ev_today_app",
                ts=format_utc_ts(now_utc),
                device_id=device.id,
                child_id=child.id,
                type="app_stop",
                subject="code.exe",
                duration_sec=600,
                policy_id="1",
            ),
            Event(
                idempotency_key="ev_today_dom",
                ts=format_utc_ts(now_utc),
                device_id=device.id,
                child_id=child.id,
                type="domain_query",
                subject="wikipedia.org",
                duration_sec=0,
                policy_id="1",
            ),
            Event(
                idempotency_key="ev_today_blk",
                ts=format_utc_ts(now_utc),
                device_id=device.id,
                child_id=child.id,
                type="blocked_app",
                subject="game.exe",
                duration_sec=0,
                policy_id="1",
            ),
            Event(
                idempotency_key="ev_old_app",
                ts=format_utc_ts(old_utc),
                device_id=device.id,
                child_id=child.id,
                type="app_stop",
                subject="oldgame.exe",
                duration_sec=1200,
                policy_id="1",
            ),
            Event(
                idempotency_key="ev_old_dom",
                ts=format_utc_ts(old_utc),
                device_id=device.id,
                child_id=child.id,
                type="domain_query",
                subject="oldsite.example",
                duration_sec=0,
                policy_id="1",
            ),
        ]
        db.add_all([parent, child, policy, device, *events])
        db.commit()
        db.refresh(parent)
        db.refresh(device)

        # 1. Agent reports 10 min used + 15 min bonus via heartbeat
        hb_req = HeartbeatRequest(
            used_sec=600,
            bonus_sec=900,
            parent_paused=False,
            parent_pause_remaining_sec=0,
            local_utc=now_utc.isoformat(),
            monotonic_sec=120.0,
            policy_version=1,
        )
        hb_resp = handle_heartbeat(hb_req, device, db)
        assert hb_resp.latest_policy_version == 1

        dash_html = parent_dashboard(_fake_request("/dashboard"), child.id, parent, db).body.decode("utf-8")
        kid_html = child_transparency_portal(_fake_request("/child-view"), child.id, parent, db).body.decode("utf-8")

        assert "Đã dùng 10 / 135 phút (gồm +15 phút thưởng)" in dash_html
        assert "2 giờ 5 phút" in dash_html
        assert "Em đã dùng 10 / 135 phút (gồm +15 phút thưởng)" in kid_html
        assert "Em còn 2 giờ 5 phút hôm nay." in kid_html
        # Child-view today lists match Tray's today scope (no 3-day-old items)
        assert "code.exe" in kid_html
        assert "wikipedia.org" in kid_html
        assert "game.exe" in kid_html
        assert "oldgame.exe" not in kid_html
        assert "oldsite.example" not in kid_html

        # 2. Optimistic ADD_TIME_15M command updates LIVE_USAGE immediately
        apply_command_to_live_usage([device.id], "ADD_TIME_15M", {"bonus_seconds": 900})
        dash_bonus2 = parent_dashboard(_fake_request("/dashboard"), child.id, parent, db).body.decode("utf-8")
        assert "Đã dùng 10 / 150 phút (gồm +30 phút thưởng)" in dash_bonus2

        # 3. Parent pause active -> both Dashboard and Child View reflect pause, never 16666
        apply_command_to_live_usage([device.id], "PARENT_PAUSE_2H", {"duration_seconds": 7200})
        dash_paused = parent_dashboard(_fake_request("/dashboard"), child.id, parent, db).body.decode("utf-8")
        kid_paused = child_transparency_portal(_fake_request("/child-view"), child.id, parent, db).body.decode("utf-8")
        assert "Đang tạm mở máy cho Bé Minh" in dash_paused
        assert "Bố mẹ đang tạm mở máy" in kid_paused
        assert "16666" not in dash_paused
        assert "16666" not in kid_paused
    finally:
        db.close()
        LIVE_USAGE.clear()
        engine.dispose()

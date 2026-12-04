"""Regression tests for fixes found during DoAn01.docx compliance audit:
1. Explicit block rules take precedence over SafeSearch redirects (e.g. blocking youtube.com).
2. Default 6-11 policy still enforces SafeSearch on allowed search/video domains.
3. AppUsageTracker emits strict 7-field app_start / app_stop events and periodic flushes.
4. OGKServiceCore wires foreground_app IPC reports and periodic BypassDetector scans with cooldown.
5. Audit log endpoint supports offset/limit pagination cleanly.
"""
import json
import os
from pathlib import Path
from unittest.mock import MagicMock

os.environ["OGK_TESTING"] = "1"

from sqlalchemy.orm import sessionmaker

from agent.core.agent_db import AgentDatabase
from agent.core.app_controller import AppUsageTracker
from agent.core.event_buffer import EventBuffer
from agent.dns.domain_engine import (
    ACTION_ALLOW,
    ACTION_BLOCK,
    ACTION_SAFESEARCH,
    DomainPolicyEngine,
)
from agent.ipc.pipe_protocol import IpcEnvelope, IpcPipeHandler
from agent.service.win_service import OGKServiceCore
from server.models.audit_log import AuditLog
from server.models.base import Base
from server.models.child import Child
from server.models.database import create_ogk_engine
from server.models.user import User
from server.routers.audit import get_child_audit_logs


def test_explicit_block_beats_safesearch_redirect():
    """Blocking youtube.com must return ACTION_BLOCK instead of redirecting to restrict.youtube.com."""
    engine = DomainPolicyEngine(safesearch_enabled=True)
    engine.load_policy(
        domain_rules=[
            {"domain": "youtube.com", "category": "entertainment", "action": "block"},
            {"domain": "google.com", "category": "unclassified", "action": "allow"},
        ],
        category_rules={"entertainment": "allow", "unclassified": "allow"},
    )

    act_yt, _, target_yt = engine.evaluate("youtube.com")
    assert act_yt == ACTION_BLOCK
    assert target_yt is None

    # Subdomain of blocked youtube.com must also be blocked, not SafeSearch-redirected
    act_www_yt, _, target_www_yt = engine.evaluate("www.youtube.com")
    assert act_www_yt == ACTION_BLOCK
    assert target_www_yt is None

    # Allowed search engine still enforces SafeSearch
    act_g, _, target_g = engine.evaluate("google.com")
    assert act_g == ACTION_SAFESEARCH
    assert target_g == "forcesafesearch.google.com"

    # Explicit allow on subdomain beats parent block AND still gets SafeSearch
    engine.load_policy(
        domain_rules=[
            {"domain": "youtube.com", "category": "entertainment", "action": "block"},
            {"domain": "www.youtube.com", "category": "entertainment", "action": "allow"},
        ]
    )
    assert engine.evaluate("youtube.com")[0] == ACTION_BLOCK
    act_sub, _, target_sub = engine.evaluate("www.youtube.com")
    assert act_sub == ACTION_SAFESEARCH
    assert target_sub == "restrict.youtube.com"


def test_domain_policy_engine_default_6_11_keeps_safesearch_active():
    """Loading the seeded 6-11 catalog keeps SafeSearch active on allowed domains and blocks social."""
    catalog_path = Path(__file__).resolve().parent.parent / "server" / "seeds" / "domain_catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    cat_rules = catalog["default_policy_6_11"]["category_rules"]

    domain_rules = []
    for cat_name, domains in catalog["categories"].items():
        action = "block" if cat_rules.get(cat_name) == "block" else "allow"
        for dom in domains:
            domain_rules.append({"domain": dom, "category": cat_name, "action": action})

    engine = DomainPolicyEngine(safesearch_enabled=True)
    engine.load_policy(domain_rules=domain_rules, category_rules=cat_rules)

    assert engine.evaluate("google.com")[0] == ACTION_SAFESEARCH
    assert engine.evaluate("www.google.com")[0] == ACTION_SAFESEARCH
    assert engine.evaluate("youtube.com")[0] == ACTION_SAFESEARCH
    assert engine.evaluate("bing.com")[0] == ACTION_SAFESEARCH
    assert engine.evaluate("facebook.com")[0] == ACTION_BLOCK
    assert engine.evaluate("khanacademy.org")[0] == ACTION_ALLOW


def test_app_usage_tracker_emits_start_stop_and_periodic_flush(tmp_path):
    """AppUsageTracker emits app_start / app_stop with accurate durations and no double counting."""
    db = AgentDatabase(tmp_path / "usage.db")
    buf = EventBuffer(db=db, device_id="dev_1", child_id="child_1")
    tracker = AppUsageTracker(event_buffer=buf, flush_interval_sec=60.0)

    # Ignore shell noise
    tracker.update("explorer.exe", is_active=True, policy_id="2", now_mono=100.0)
    assert tracker.current_app is None
    assert buf.get_pending_batch() == []

    # Focus chrome.exe -> emits app_start (duration 0)
    tracker.update("chrome.exe", is_active=True, policy_id="2", now_mono=100.0)
    # 60s continuous use -> periodic flush emits app_stop (60s)
    tracker.update("chrome.exe", is_active=True, policy_id="2", now_mono=160.0)
    # Switch to code.exe after another 25s -> emits app_stop (25s) for chrome, app_start (0) for code
    tracker.update("code.exe", is_active=True, policy_id="2", now_mono=185.0)
    # User goes idle / locks screen after 30s -> emits app_stop (30s) for code
    tracker.update("code.exe", is_active=False, policy_id="2", now_mono=215.0)

    events = buf.get_pending_batch()
    summary_pairs = [(e["type"], e["subject"], e["duration_sec"]) for e in events]
    assert summary_pairs == [
        ("app_start", "chrome.exe", 0),
        ("app_stop", "chrome.exe", 60),
        ("app_stop", "chrome.exe", 25),
        ("app_start", "code.exe", 0),
        ("app_stop", "code.exe", 30),
    ]

    # Today summary in agent_db aggregates chrome.exe = 85s, code.exe = 30s
    today = db.get_today_usage_summary(limit=5)
    by_app = {row["subject"]: row["duration_sec"] for row in today["top_apps"]}
    assert by_app["chrome.exe"] == 85
    assert by_app["code.exe"] == 30


def test_service_activity_report_and_bypass_detector_wiring(tmp_path):
    """OGKServiceCore receives foreground_app via IPC and logs BypassDetector findings with cooldown."""
    core = OGKServiceCore(db_path=str(tmp_path / "svc.db"))
    core.event_buffer.device_id = "dev_svc"
    core.event_buffer.child_id = "child_svc"

    # 1. IPC GET_SESSION_STATUS carries foreground_app to _on_user_activity
    env = IpcEnvelope(
        msg_type="GET_SESSION_STATUS",
        payload={"idle_sec": 1.0, "session_locked": False, "foreground_app": "notepad.exe"},
    )
    resp = core.ipc_handler.handle_envelope(env)
    assert resp.type == "SESSION_STATUS_RESPONSE"
    assert core._current_foreground_app() == "notepad.exe"

    # 2. BypassDetector wired into _check_bypass_vectors with cooldown
    core.bypass_detector.scan_all_bypass_vectors = MagicMock(
        return_value={
            "has_bypass": True,
            "vpn_adapters": ["WireGuard Tunnel"],
            "system_proxy": {"enabled": True, "server": "1.2.3.4:8080", "pac_url": None},
            "dot_connections": [{"pid": 123, "remote_ip": "1.1.1.1", "port": 853}],
        }
    )
    core._check_bypass_vectors()
    # Immediate second scan must be deduplicated by cooldown
    core._check_bypass_vectors()

    events = core.event_buffer.get_pending_batch()
    subjects = [e["subject"] for e in events if e["type"] == "quota_warning"]
    assert sorted(subjects) == ["bypass_dot", "bypass_proxy", "bypass_vpn"]


def test_audit_router_pagination_offset_and_limit(tmp_path):
    """GET /api/v1/audit/{child_id} paginates results cleanly using offset and limit."""
    engine = create_ogk_engine(f"sqlite:///{tmp_path / 'audit.db'}")
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with SessionLocal() as db:
        parent = User(id="p_pag", email="pag@test.com", password_hash="hash", role="parent")
        child = Child(id="c_pag", parent_id=parent.id, display_name="Bé An", age_group="6-11")
        db.add_all([parent, child])
        db.commit()

        for i in range(5):
            db.add(
                AuditLog(
                    actor_id=parent.id,
                    actor_role="parent",
                    child_id=child.id,
                    ip_address="127.0.0.1",
                    action=f"ACTION_{i}",
                    ts_utc=f"2026-12-01T00:00:0{i}+00:00",
                )
            )
        db.commit()

        page1 = get_child_audit_logs(child.id, current_user=parent, db=db, limit=2, offset=0)
        page2 = get_child_audit_logs(child.id, current_user=parent, db=db, limit=2, offset=2)
        page3 = get_child_audit_logs(child.id, current_user=parent, db=db, limit=2, offset=4)

        assert [r.action for r in page1] == ["ACTION_4", "ACTION_3"]
        assert [r.action for r in page2] == ["ACTION_2", "ACTION_1"]
        assert [r.action for r in page3] == ["ACTION_0"]

    engine.dispose()

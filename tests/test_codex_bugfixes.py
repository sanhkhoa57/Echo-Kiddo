"""Regression tests for bugs identified in the joint Codex + Antigravity audit."""
import asyncio
import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

os.environ["OGK_TESTING"] = "1"

import pytest
from sqlalchemy.orm import sessionmaker

from agent.core.agent_db import AgentDatabase
from agent.core.app_controller import AppController, spared_by_name
from agent.core.policy_verifier import calculate_policy_signature
from agent.core.screen_time import ScreenTimeManager
from agent.dns.domain_engine import ACTION_ALLOW, DomainPolicyEngine
from agent.platform.bypass_detector import BypassDetector
from agent.sync.server_client import AgentServerClient
from server.models.audit_log import AuditLog
from server.models.base import Base
from server.models.child import Child
from server.models.database import create_ogk_engine
from server.models.device import Device
from server.models.user import User
from server.routers.audit import get_child_audit_logs
from server.routers.events import ingest_events_batch
from server.schemas.event import EventBatchRequest, EventCreate, EventType
from server.services.command_hub import CommandHub


def test_graded_fail_open_resists_forward_clock_jump(tmp_path):
    """Advancing the PC clock +8 days (captured in wall_offset_sec) must NOT trigger ADR-01 fail-open."""
    db = AgentDatabase(tmp_path / "st.db")
    mgr = ScreenTimeManager(db=db)
    # Simulate server sync 1 hour ago, while wall clock was jumped forward by +8 days
    now_utc = datetime.now(timezone.utc)
    mgr.last_server_sync_utc = (now_utc - timedelta(days=8) - timedelta(hours=1)).isoformat()
    # Suppose local wall clock is actually +8 days ahead of trusted time
    mgr.wall_offset_sec = 8 * 86400.0
    assert mgr.is_graded_fail_open() is False

    # Genuine 8 days offline (no clock jump) DOES trigger ADR-01
    mgr.wall_offset_sec = 0.0
    assert mgr.is_graded_fail_open() is True


def test_screen_time_persists_manual_lock_bonus_and_watermark_across_restart(tmp_path):
    """manual_lock_active, bonus_sec, last_server_sync_utc survive restart; backwards clock never lowers watermark."""
    db_path = tmp_path / "persist.db"
    db = AgentDatabase(db_path)
    mgr = ScreenTimeManager(db=db, mock_idle_fn=lambda: 0.0)
    mgr.used_total_sec = 1800
    mgr.add_bonus_time(900)
    mgr.set_manual_lock(True)

    future_wm = (datetime.now(timezone.utc) + timedelta(hours=3)).isoformat()
    mgr.last_wall_clock_utc = future_wm
    mgr._persist_state_to_db()
    mgr.tick()
    # Watermark must NOT be overwritten by the earlier current clock
    assert mgr.last_wall_clock_utc == future_wm
    assert mgr.clock_tampered_flag is True

    # Restart ScreenTimeManager from the same DB
    mgr2 = ScreenTimeManager(db=AgentDatabase(db_path), mock_idle_fn=lambda: 0.0)
    assert mgr2.used_total_sec == 1800
    assert mgr2.bonus_sec == 900
    assert mgr2.manual_lock_active is True
    assert mgr2.clock_tampered_flag is True


def test_spared_by_name_blocks_renamed_system_exe_and_sha256_no_fallback(tmp_path):
    """Renamed game in user folder is NOT spared; SHA-256-pinned rule does NOT match another binary by name."""
    assert spared_by_name("svchost.exe", r"C:\Users\Kid\Downloads\svchost.exe") is False
    assert spared_by_name("python.exe", r"C:\Users\Kid\Desktop\python.exe") is False
    assert spared_by_name("svchost.exe", r"C:\Windows\System32\svchost.exe") is True
    assert spared_by_name("svchost.exe", "") is True  # inaccessible SYSTEM process

    # SHA-256-pinned block rule must NOT block a different file that happens to share the filename
    benign = tmp_path / "game.exe"
    benign.write_bytes(b"benign-content-not-matching-hash")
    ctrl = AppController()
    fake_proc = MagicMock()
    fake_proc.info = {"pid": 999999, "name": "game.exe", "exe": str(benign)}
    fake_proc.pid = 999999

    import psutil
    orig_iter = psutil.process_iter
    try:
        psutil.process_iter = lambda attrs=None: [fake_proc]
        violations = ctrl.scan_and_enforce(
            app_rules=[{"exe_name": "game.exe", "sha256": "0" * 64, "action": "block", "category": "gaming"}],
            dry_run=True,
        )
        assert violations == []
    finally:
        psutil.process_iter = orig_iter


def test_suffix_trie_preserves_allow_over_block_on_same_node():
    """Allowlist > Blocklist must hold for subdomains even if a block rule is loaded after an allow rule."""
    engine = DomainPolicyEngine(safesearch_enabled=False)
    engine.load_policy(
        domain_rules=[
            {"domain": "example.org", "category": "education", "action": "allow"},
            {"domain": "example.org", "category": "education", "action": "block"},
        ]
    )
    assert engine.evaluate("example.org")[0] == ACTION_ALLOW
    assert engine.evaluate("sub.example.org")[0] == ACTION_ALLOW


def test_audit_api_redacts_secret_keys(tmp_path):
    """GET /api/v1/audit/{child_id} strips pairing codes and secrets before returning to parent or child-view."""
    engine = create_ogk_engine(f"sqlite:///{tmp_path / 'audit_redact.db'}")
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with SessionLocal() as db:
        parent = User(id="p_red", email="red@test.com", password_hash="h", role="parent")
        child = Child(id="c_red", parent_id=parent.id, display_name="Bé Na", age_group="6-11")
        db.add_all([parent, child])
        db.commit()
        db.add(
            AuditLog(
                actor_id=parent.id,
                actor_role="parent",
                child_id=child.id,
                ip_address="127.0.0.1",
                action="CREATE_PAIRING_CODE",
                new_value_json=json.dumps({"code": "SECRET88", "expires_at": "2026-12-05T00:00:00Z"}),
            )
        )
        db.commit()

        rows = get_child_audit_logs(child.id, current_user=parent, db=db, limit=100, offset=0)
        assert len(rows) == 1
        parsed = json.loads(rows[0].new_value_json)
        assert "code" not in parsed
        assert parsed["expires_at"] == "2026-12-05T00:00:00Z"

    engine.dispose()


@pytest.mark.asyncio
async def test_full_command_queue_preserves_old_commands_and_other_targets(monkeypatch, command_sessions):
    from server.services import command_hub as hub_module

    monkeypatch.setattr(hub_module, "MAX_PENDING_COMMANDS_PER_DEVICE", 1)
    hub = CommandHub()
    sessions = command_sessions("available", "offline")
    with sessions() as db:
        purge = await hub.send_command("offline", "PURGE_DATA", db=db)
    committed = []

    restarted_hub = CommandHub()
    with sessions() as db:
        with pytest.raises(hub_module.CommandQueueFull):
            await restarted_hub.send_commands(["available", "offline"], "LOCK_NOW", db=db,
                                              before_enqueue=lambda: committed.append(True))

        assert restarted_hub.get_pending_commands("offline", db=db) == [purge]
        assert not restarted_hub.get_pending_commands("available", db=db)
        assert not committed

        assert restarted_hub.ack_command_ids("available", [purge["command_id"]], db=db) == 0
        assert restarted_hub.ack_command_ids("offline", [purge["command_id"]], db=db) == 1
        db.commit()
        sent = await restarted_hub.send_commands(["available", "offline"], "LOCK_NOW", db=db,
                                                   before_enqueue=lambda: committed.append(True))
        assert set(sent) == {"available", "offline"}
        assert committed == [True]


@pytest.mark.asyncio
async def test_command_hub_ack_ids_and_disconnect_closes_socket(command_sessions):
    """ACK removes delivered commands, and socket disconnect preserves undelivered commands."""
    hub = CommandHub()
    fake_ws = AsyncMock()
    with command_sessions("dev_hub")() as db:
        await hub.connect("dev_hub", fake_ws, lambda: hub.get_pending_commands("dev_hub", db=db))
        cmd = await hub.send_command("dev_hub", "ADD_TIME_15M", {"bonus_seconds": 900}, db=db)
        assert hub.get_pending_commands("dev_hub", db=db) == [cmd]

        assert hub.ack_command_ids("dev_hub", [cmd["command_id"]], db=db) == 1
        db.commit()
        assert hub.get_pending_commands("dev_hub", db=db) == []

        pending = await hub.send_command("dev_hub", "LOCK_NOW", db=db)
        await hub.disconnect("dev_hub", close_code=1008)
        fake_ws.close.assert_awaited_once_with(code=1008)
        assert hub.is_connected("dev_hub") is False
        assert hub.get_pending_commands("dev_hub", db=db) == [pending]


def test_events_batch_deduplicates_duplicate_keys_within_same_batch(tmp_path):
    """Two events with the same idempotency_key in one batch must succeed idempotently (no 500 IntegrityError)."""
    engine = create_ogk_engine(f"sqlite:///{tmp_path / 'batch.db'}")
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with SessionLocal() as db:
        parent = User(id="p_b", email="b@test.com", password_hash="h", role="parent")
        child = Child(id="c_b", parent_id=parent.id, display_name="Bé Bi", age_group="6-11")
        dev = Device(id="d_b", child_id=child.id, device_name="PC-1", fingerprint_hash="f" * 64)
        db.add_all([parent, child, dev])
        db.commit()

        evt = EventCreate(
            idempotency_key="dup-key-123",
            ts="2026-12-04T10:00:00+00:00",
            device_id=dev.id,
            child_id=child.id,
            type=EventType.DOMAIN_QUERY,
            subject="wikipedia.org",
            duration_sec=0,
            policy_id="1",
        )
        resp = ingest_events_batch(EventBatchRequest(events=[evt, evt]), current_device=dev, db=db)
        assert resp.accepted_count == 1
        assert resp.duplicate_count == 1

    engine.dispose()


def test_bypass_detector_flags_pac_url_and_policy_downgrade_rejected(tmp_path):
    """BypassDetector flags PAC URL; AgentServerClient rejects policy version downgrade."""
    bd = BypassDetector()
    bd.detect_vpn_adapters = lambda: []
    bd.detect_dot_connections = lambda: []
    bd.detect_system_proxy = lambda: {"enabled": False, "server": None, "pac_url": "http://proxy.bad/wpad.dat"}
    res = bd.scan_all_bypass_vectors()
    assert res["has_bypass"] is True

    secret = "unit-test-policy-secret"
    client = AgentServerClient(server_url="http://127.0.0.1:8000", device_id="d1", child_id="c1", device_secret=secret)

    def _signed(ver: int) -> dict:
        p = {
            "child_id": "c1",
            "version": ver,
            "daily_limit_weekday_min": 60,
            "daily_limit_weekend_min": 90,
            "schedule_matrix_7x48": "1" * 336,
            "category_budgets_json": "{}",
            "app_rules_json": "[]",
            "domain_rules_json": "[]",
            "updated_at_utc": "2026-12-04T10:00:00+00:00",
        }
        p["signature"] = calculate_policy_signature(p, secret)
        return p

    assert client._apply_policy(_signed(3)) is True
    assert client.current_policy_version == 3
    # Downgrade to v2 must be rejected
    assert client._apply_policy(_signed(2)) is False
    assert client.current_policy_version == 3

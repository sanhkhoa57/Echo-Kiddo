"""Regression tests for the December 2026 stability review: DNS never left on a dead proxy,
commands never applied twice, dashboard never shows invented usage."""
import asyncio
import json
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest
from fastapi import HTTPException

from agent.core import app_controller as ac
from agent.core.agent_db import AgentDatabase
from agent.core.screen_time import ScreenTimeManager
from agent.dns import dns_proxy as dp
from agent.platform import network_guard as ng
from agent.service import win_service
from agent.sync import server_client as sc
from server.routers import commands, heartbeat, web

REPORT = {"today_active_min": 45, "today_limit_min": 120}
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows adapters only")


@pytest.fixture(autouse=True)
def _clean_live_usage():
    heartbeat.LIVE_USAGE.clear()
    yield
    heartbeat.LIVE_USAGE.clear()


def _reading(used=600, bonus=0, at=None, **extra):
    at = at or datetime.now(timezone.utc)
    return {"used_sec": used, "bonus_sec": bonus, "parent_paused": False,
            "parent_pause_remaining_sec": 0, "at_utc": at.isoformat(), **extra}


def _today(*device_ids):
    return web._today_view(REPORT, web._live_device_state([SimpleNamespace(id=i) for i in device_ids]))


# ------------------------------------------------------------------ dashboard figures
def test_command_without_a_reading_does_not_invent_zero_usage():
    heartbeat.apply_command_to_live_usage(["d"], "ADD_TIME_15M", {"bonus_seconds": 900})
    assert _today("d")["used_min"] == 45  # still the figure from today's events


def test_command_does_not_turn_yesterdays_reading_into_todays():
    heartbeat.LIVE_USAGE["d"] = _reading(7200, 900, datetime.now(timezone.utc) - timedelta(days=1))
    for command in ("ADD_TIME_15M", "LOCK_NOW", "PARENT_PAUSE_2H"):
        heartbeat.apply_command_to_live_usage(["d"], command, {})
    view = _today("d")
    assert (view["used_min"], view["bonus_min"], view["parent_paused"]) == (45, 0, False)


def test_bonus_already_confirmed_by_a_heartbeat_is_not_counted_twice():
    sent_at = datetime.now(timezone.utc)
    heartbeat.LIVE_USAGE["d"] = _reading(600, 900, sent_at)
    heartbeat.apply_command_to_live_usage(["d"], "ADD_TIME_15M", {"bonus_seconds": 900}, sent_at)
    assert _today("d")["bonus_min"] == 15


def test_bonus_does_not_extend_a_running_parent_pause():
    now = datetime.now(timezone.utc)
    started = (now - timedelta(minutes=110)).isoformat()
    heartbeat.LIVE_USAGE["d"] = _reading(at=now, parent_paused=True, pause_at_utc=started)
    heartbeat.LIVE_USAGE["d"]["parent_pause_remaining_sec"] = 7200
    heartbeat.apply_command_to_live_usage(["d"], "ADD_TIME_15M", {})
    assert _today("d")["parent_pause_remaining_min"] == 10


def test_figures_of_two_devices_are_not_mixed():
    heartbeat.LIVE_USAGE["a"] = _reading(120 * 60)
    heartbeat.LIVE_USAGE["b"] = _reading(10 * 60, 900)
    view = _today("a", "b")
    assert view["over"] is True and view["limit_min"] == 120 and view["remaining_min"] == 0


@pytest.mark.parametrize("value", ["invalid", -1, 0, 1.5, True, None, 10 ** 9])
def test_malformed_command_duration_is_refused_before_it_is_queued(value):
    payload = commands.UrgentCommandRequest(child_id="c", command="ADD_TIME_15M",
                                            params={"bonus_seconds": value})
    db = MagicMock()
    with pytest.raises(HTTPException) as err:
        asyncio.run(commands.send_urgent_command(payload, MagicMock(), MagicMock(), db))
    assert err.value.status_code == 400
    db.add.assert_not_called()


# ------------------------------------------------------------------ sync client
def _signed(client, command_id="cmd_1", params=None):
    import hashlib
    import hmac
    params, issued = params or {"bonus_seconds": 900}, "2026-12-11T00:00:00+00:00"
    data = f"{command_id}:ADD_TIME_15M:{issued}:{json.dumps(params, sort_keys=True)}"
    return {"command_id": command_id, "command": "ADD_TIME_15M", "issued_at_utc": issued, "params": params,
            "signature": hmac.new(client.policy_secret().encode(), data.encode(), hashlib.sha256).hexdigest()}


def test_redelivered_bonus_is_not_granted_again_after_a_restart(tmp_path):
    db = AgentDatabase(str(tmp_path / "agent.db"))

    def _start():
        mgr = ScreenTimeManager(db=db)
        return sc.AgentServerClient(server_url="https://x.invalid", db=db, screen_time_mgr=mgr), mgr

    client, mgr = _start()
    cmd = _signed(client)
    assert asyncio.run(client.handle_command_envelope(cmd)) is True
    assert mgr.bonus_sec == 900

    client, mgr = _start()  # the ACK never reached the server, so it sends the command again
    assert asyncio.run(client.handle_command_envelope(cmd)) is False
    assert mgr.bonus_sec == 900


def test_heartbeat_still_works_with_an_older_server():
    bodies = []

    def _old_server(request):
        body = json.loads(request.content)
        bodies.append(body)
        if "bonus_sec" in body:
            return httpx.Response(422, json={"detail": "extra_forbidden"})
        return httpx.Response(200, json={"latest_policy_version": 1})

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(_old_server)) as http:
            client = sc.AgentServerClient(server_url="https://x.invalid", device_id="d",
                                          access_token="t", http_client=http)
            await client.send_heartbeat()
            await client.send_heartbeat()

    asyncio.run(_run())
    assert ["bonus_sec" in b for b in bodies] == [True, False, False]


def test_sync_loop_survives_a_very_long_outage(monkeypatch):
    client = sc.AgentServerClient(server_url="https://x.invalid", device_id="d", access_token="t")
    delays = []

    async def _down():
        raise RuntimeError("offline")

    async def _wait(sec):
        delays.append(sec)
        client._running = len(delays) < 1100  # 2 ** 1024 used to overflow here

    client.send_heartbeat = _down
    monkeypatch.setattr(client, "_wait_next_sync", _wait)
    client._running = True
    asyncio.run(client._sync_worker_loop())
    assert len(delays) == 1100 and delays[-1] == sc.SYNC_INTERVAL_SEC


def test_command_wakes_the_sync_loop_at_once():
    client = sc.AgentServerClient(server_url="https://x.invalid")

    async def _run():
        client._sync_now_event = asyncio.Event()
        client._sync_loop = asyncio.get_running_loop()
        asyncio.get_running_loop().call_later(0.05, client.trigger_immediate_sync)
        await asyncio.wait_for(client._wait_next_sync(60), timeout=5)
        assert not client._sync_now_event.is_set()

    asyncio.run(_run())


def test_websocket_backs_off_when_only_the_upgrade_is_refused(monkeypatch):
    client = sc.AgentServerClient(server_url="http://x.invalid", device_id="d",
                                  access_token="t", refresh_token="r")
    sleeps = []

    def _refused(*a, **k):
        raise RuntimeError("HTTP 502")

    async def _refresh():
        return True

    async def _sleep(sec):
        sleeps.append(sec)
        client._running = len(sleeps) < 8

    monkeypatch.setattr(sc.websockets, "connect", _refused)
    monkeypatch.setattr(sc.asyncio, "sleep", _sleep)
    client.refresh_access_token = _refresh
    client._running = True
    asyncio.run(client.run_websocket_loop())
    backoffs = sleeps[1::2]
    assert sleeps[0::2] == [0.5] * 4
    assert backoffs == sorted(backoffs) and backoffs[-1] > 16


# ------------------------------------------------------------------ DNS never left dead
def _adapter(name, guid, dns, dhcp=True, v6=()):
    return {"name": name, "guid": guid, "dhcp": dhcp, "dns": list(dns), "dns6_static": list(v6)}


@windows_only
def test_adapter_plugged_in_later_is_restored_too(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(ng, "_netsh", lambda args: sent.append(args) or True)
    guard = ng.NetworkDnsGuard(db=AgentDatabase(str(tmp_path / "agent.db")))
    wifi, usb = _adapter("Wi-Fi", "{1}", ["10.0.0.1"]), _adapter("USB", "{2}", ["9.9.9.9"], dhcp=False)
    guard._get_current_adapters_config = lambda: [wifi]
    guard.capture_and_save_snapshot()
    guard._get_current_adapters_config = lambda: [_adapter("Wi-Fi", "{1}", ["127.0.0.1"], dhcp=False), usb]
    assert guard.check_and_enforce_anti_tamper() is True
    sent.clear()
    assert guard.restore_original_dns() is True
    assert any('"USB"' in c and "9.9.9.9" in c for c in sent)


@windows_only
def test_lock_after_a_restore_takes_a_snapshot_first(tmp_path, monkeypatch):
    monkeypatch.setattr(ng, "_netsh", lambda args: True)
    db = AgentDatabase(str(tmp_path / "agent.db"))
    guard = ng.NetworkDnsGuard(db=db)
    guard._get_current_adapters_config = lambda: [_adapter("Wi-Fi", "{1}", ["10.0.0.1"])]
    guard.capture_and_save_snapshot()
    guard.restore_original_dns()
    assert guard.check_and_enforce_anti_tamper() is True
    assert db.has_active_snapshot("NETWORK_DNS")
    assert "10.0.0.1" in db.get_snapshot("NETWORK_DNS")["data_json"]


@windows_only
def test_restore_waits_for_a_lock_in_progress_and_is_the_last_word(tmp_path, monkeypatch):
    sent, locking = [], threading.Event()

    def _slow_netsh(args):
        if "127.0.0.1" in args:
            locking.set()
            time.sleep(0.2)
        sent.append(args)
        return True

    monkeypatch.setattr(ng, "_netsh", _slow_netsh)
    guard = ng.NetworkDnsGuard(db=AgentDatabase(str(tmp_path / "agent.db")))
    guard._get_current_adapters_config = lambda: [_adapter("A", "{1}", ["10.0.0.1"]),
                                                  _adapter("B", "{2}", ["10.0.0.1"])]
    worker = threading.Thread(target=guard.lock_dns_to_loopback)
    worker.start()
    assert locking.wait(5)
    guard.shutting_down = True
    assert guard.restore_original_dns() is True
    worker.join(5)
    locks = [i for i, c in enumerate(sent) if "127.0.0.1" in c]
    restores = [i for i, c in enumerate(sent) if "source=dhcp" in c]
    assert len(locks) == 1 and max(locks) < min(restores)


def test_proxy_that_cannot_start_after_a_crash_releases_dns(tmp_path, monkeypatch):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    restored = []

    async def _no_port():
        return False

    async def _noop():
        core.running = False

    monkeypatch.setattr(core.dns_proxy, "start", _no_port)
    monkeypatch.setattr(core.server_client, "start", _noop)
    monkeypatch.setattr(core.net_guard, "restore_original_dns", lambda: restored.append(1) or True)
    for locked in (True, False):
        monkeypatch.setattr(core.net_guard, "is_locked_to_loopback", lambda v=locked: v)
        core.running = True
        core._run_async_worker()
    assert restored == [1]  # adapters that are not on our proxy are left untouched


def test_crashed_async_worker_gives_dns_back_and_restarts(tmp_path, monkeypatch):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    steps = []

    def _loop():
        steps.append("run")
        if steps.count("run") == 1:
            core.dns_proxy.is_running = True
            raise ValueError("too many file descriptors in select()")

    monkeypatch.setattr(core, "_run_async_loop", _loop)
    monkeypatch.setattr(core.net_guard, "is_locked_to_loopback", lambda: True)
    monkeypatch.setattr(core.net_guard, "restore_original_dns",
                        lambda: steps.append(f"restore proxy={core.dns_proxy.is_running}") or True)
    monkeypatch.setattr(win_service, "ASYNC_RESTART_DELAY_SEC", 0)
    core.running = True
    core._run_async_worker()
    assert steps == ["run", "restore proxy=False", "run"]


def test_upstreams_follow_the_network_the_pc_is_on(tmp_path, monkeypatch):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    monkeypatch.setattr(core.net_guard, "current_dhcp_upstreams", lambda: ["172.16.0.1"])
    monkeypatch.setattr(core.net_guard, "original_upstreams", lambda: ["192.168.1.1", "172.16.0.1"])
    core._refresh_upstreams()
    assert core.dns_proxy.extra_upstreams == ["172.16.0.1", "192.168.1.1"]


def test_idle_tcp_clients_are_dropped_and_capped(monkeypatch):
    monkeypatch.setattr(dp, "TCP_IDLE_TIMEOUT_SEC", 0.3)
    monkeypatch.setattr(dp, "MAX_TCP_CLIENTS", 2)

    async def _run():
        proxy = dp.DnsProxyServer(dp.DomainPolicyEngine())
        server = await asyncio.start_server(proxy._handle_tcp_connection, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        conns = [await asyncio.open_connection("127.0.0.1", port) for _ in range(2)]
        await asyncio.sleep(0.05)
        assert len(proxy._tcp_clients) == 2
        extra, extra_w = await asyncio.open_connection("127.0.0.1", port)
        assert await asyncio.wait_for(extra.read(), 0.2) == b""      # over the cap: closed at once
        for reader, _ in conns:
            assert await asyncio.wait_for(reader.read(), 2) == b""   # idle: closed by the proxy
        assert not proxy._tcp_clients
        for w in [extra_w] + [w for _, w in conns]:
            w.close()
        server.close()

    asyncio.run(_run())


def test_real_crash_frees_the_port_and_the_proxy_comes_back(tmp_path, monkeypatch):
    """The loop dies with live sockets; the restarted proxy must get the same port again."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    core.dns_proxy.port = port
    core.dns_proxy.listen_ipv6 = False
    running = []

    async def _client_start():
        running.append(core.dns_proxy.is_running)
        if len(running) == 1:
            raise ValueError("too many file descriptors in select()")
        core.running = False

    monkeypatch.setattr(core.server_client, "start", _client_start)
    monkeypatch.setattr(core, "_lock_dns_to_proxy", lambda: None)
    monkeypatch.setattr(core.net_guard, "is_locked_to_loopback", lambda: False)
    monkeypatch.setattr(win_service, "ASYNC_RESTART_DELAY_SEC", 0)
    core.running = True
    core._run_async_worker()
    assert running == [True, True]


def test_proxy_is_retried_when_port_53_was_taken_at_boot(tmp_path, monkeypatch):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    starts, locked = [], []

    async def _start():
        starts.append(1)
        core.dns_proxy.is_running = len(starts) == 2
        return core.dns_proxy.is_running

    async def _noop():
        pass

    def _lock():
        locked.append(1)
        core.running = False

    monkeypatch.setattr(core.dns_proxy, "start", _start)
    monkeypatch.setattr(core.server_client, "start", _noop)
    monkeypatch.setattr(core, "_lock_dns_to_proxy", _lock)
    monkeypatch.setattr(core.net_guard, "is_locked_to_loopback", lambda: False)
    monkeypatch.setattr(win_service, "DNS_RETRY_SEC", 0)
    core.running = True
    core._run_async_worker()
    assert len(starts) == 2 and locked == [1]


@windows_only
def test_replacement_adapter_with_the_same_name_keeps_its_own_dns(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(ng, "_netsh", lambda args: sent.append(args) or True)
    guard = ng.NetworkDnsGuard(db=AgentDatabase(str(tmp_path / "agent.db")))
    guard._get_current_adapters_config = lambda: [_adapter("Ethernet", "{A}", ["10.0.0.1"])]
    guard.capture_and_save_snapshot()
    guard._get_current_adapters_config = lambda: [_adapter("Ethernet", "{B}", ["9.9.9.9"], dhcp=False)]
    guard.check_and_enforce_anti_tamper()
    sent.clear()
    guard.restore_original_dns()
    assert "9.9.9.9" in [c for c in sent if "ipv4" in c][-1]


def test_dhcp_resolver_is_not_preferred_over_static_dns(tmp_path):
    guard = ng.NetworkDnsGuard(db=AgentDatabase(str(tmp_path / "agent.db")))
    adapters = [dict(_adapter("Wi-Fi", "{1}", ["10.0.0.1"]), dhcp_dns=["10.0.0.1"]),
                dict(_adapter("LAN", "{2}", ["9.9.9.9"], dhcp=False), dhcp_dns=["10.9.9.1"])]
    guard._get_current_adapters_config = lambda: adapters
    guard.capture_and_save_snapshot()
    assert guard.current_dhcp_upstreams() == ["10.0.0.1"]


# ------------------------------------------------------------------ app control
@windows_only
def test_original_filename_is_read_from_a_real_program(tmp_path):
    import shutil
    renamed = tmp_path / "homework.exe"
    shutil.copy(r"C:\Windows\System32\notepad.exe", renamed)
    assert (ac.extract_pe_original_filename(str(renamed)) or "").lower() == "notepad.exe"
    assert ac.extract_pe_original_filename(str(tmp_path / "missing.exe")) is None


def test_block_rule_never_kills_a_service(monkeypatch):
    procs = [SimpleNamespace(pid=p, info={"pid": p, "name": "game.exe", "exe": ""}) for p in (10, 11)]
    monkeypatch.setattr(ac.psutil, "process_iter", lambda attrs: procs)
    monkeypatch.setattr(ac, "get_process_session_id", lambda pid: 0 if pid == 10 else 1)
    found = ac.AppController().scan_and_enforce([{"exe_name": "game.exe", "action": "block"}], dry_run=True)
    assert [v["pid"] for v in found] == [11]


def test_sleep_is_not_reported_as_app_usage():
    events = []
    buf = SimpleNamespace(record_event=lambda **e: events.append((e["event_type"], e["duration_sec"])))
    tracker = ac.AppUsageTracker(event_buffer=buf)
    tracker.update("code.exe", now_mono=0.0)
    tracker.update("code.exe", now_mono=30.0)
    tracker.update("code.exe", now_mono=30.0 + 8 * 3600)  # lid closed overnight
    tracker.flush(now_mono=40.0 + 8 * 3600)
    assert [e for e in events if e[0] == "app_stop"] == [("app_stop", 30), ("app_stop", 10)]


# ------------------------------------------------------------------ tray
def test_only_one_eye_break_window_at_a_time(monkeypatch):
    from agent.ui import tray_app
    app = tray_app.TrayApplication(headless=True)
    app.headless = False
    started = []
    monkeypatch.setattr(tray_app.threading, "Thread",
                        lambda target, daemon: SimpleNamespace(start=lambda: started.append(target)))
    app.show_eye_break_reminder()
    app.show_eye_break_reminder()
    assert len(started) == 1


# ------------------------------------------------------------------ parent pause
def test_parent_pause_rests_website_rules_but_a_plain_unlock_does_not(tmp_path):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    mgr, engine = core.screen_time_mgr, core.domain_engine
    engine.exact_block.add("blocked.example")

    mgr.activate_parent_pause(900)  # "Mở khóa" / PIN: time only
    assert engine.evaluate("blocked.example")[0] == "BLOCK" and not core._controls_paused()

    mgr.activate_parent_pause(7200, all_controls=True)  # "Tạm nghỉ 2 giờ"
    core.dns_proxy.cache.put("www.google.com", 1, b"safesearch answer", ttl=300)
    assert core._controls_paused()
    assert core.dns_proxy.cache.get("www.google.com", 1) is None
    assert engine.evaluate("blocked.example")[0] == "ALLOW"
    assert engine.evaluate("www.google.com")[0] == "ALLOW"
    assert engine.evaluate("use-application-dns.net")[0] == "DOH_CANARY"

    mgr.cancel_parent_pause()
    assert engine.evaluate("blocked.example")[0] == "BLOCK" and not core._controls_paused()


def test_pause_command_rests_every_control(tmp_path):
    mgr = ScreenTimeManager(db=AgentDatabase(str(tmp_path / "agent.db")))
    client = sc.AgentServerClient(server_url="https://x.invalid", screen_time_mgr=mgr)
    asyncio.run(client._execute_command({"command": "PARENT_PAUSE_2H", "params": {"duration_seconds": 7200}}))
    assert mgr.are_controls_paused()
    asyncio.run(client._execute_command({"command": "LOCK_NOW", "params": {}}))
    assert not mgr.are_controls_paused() and not mgr.is_parent_paused()


# ------------------------------------------------------------------ functional review
def test_quota_counts_real_time_even_when_ticks_are_slow(tmp_path):
    clock = {"t": 1000.0}
    start = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)
    mgr = ScreenTimeManager(db=AgentDatabase(str(tmp_path / "agent.db")),
                            mock_idle_fn=lambda: 0.0, local_tz=timezone.utc,
                            wall_utc_fn=lambda: start + timedelta(seconds=clock["t"] - 1000.0),
                            monotonic_fn=lambda: clock["t"], elapsed_fn=lambda: clock["t"])
    mgr.tick()
    for _ in range(3600):          # an hour of 1.4 s ticks
        clock["t"] += 1.4
        mgr.tick()
    assert abs(mgr.used_total_sec - 3600 * 1.4) <= 2


def test_events_older_than_90_days_are_dropped_even_if_never_sent(tmp_path):
    db = AgentDatabase(str(tmp_path / "agent.db"))
    old = (datetime.now(timezone.utc) - timedelta(days=91)).isoformat()
    db.enqueue_event("old", old, "d", "c", "app_stop", "a.exe", 5, "1")
    with db.get_connection() as conn:
        conn.execute("UPDATE event_queue SET created_at_utc = ?;", (old,))
    db.enqueue_event("new", datetime.now(timezone.utc).isoformat(), "d", "c", "app_stop", "b.exe", 5, "1")
    assert db.prune_expired_events() == 1
    assert [e["idempotency_key"] for e in db.get_unsynced_events()] == ["new"]


def test_nothing_is_recorded_or_sent_while_the_tray_is_hidden(tmp_path):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    core.dns_proxy.record_events = True
    core._handle_unprotected_halt()
    assert core.dns_proxy.record_events is False and core.server_client.upload_paused is True
    assert asyncio.run(core.server_client.upload_event_batch()) == 0
    core.session_launcher.is_unprotected_halt = True
    core._on_tray_ready()
    assert core.dns_proxy.record_events is True and core.server_client.upload_paused is False


def test_bearer_header_wins_over_a_session_cookie():
    from server.auth.dependencies import get_token_from_request
    assert get_token_from_request(None, "cookie-jwt", "Bearer header-jwt") == "header-jwt"
    assert get_token_from_request(None, "cookie-jwt", None) == "cookie-jwt"


def test_first_request_for_more_time_is_sent_at_once(tmp_path):
    """It used to wait for the next 60 s sync, so two requests showed up together."""
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    client = core.server_client
    client.device_id, client.child_id, client.access_token = "d", "c", "t"
    client._sync_identity()
    idle, sent = threading.Event(), threading.Event()
    uploaded = []

    async def _heartbeat():
        return {}

    async def _upload():
        batch = core.event_buffer.get_pending_batch()
        uploaded.extend(e["type"] for e in batch)
        core.event_buffer.mark_synced([e["idempotency_key"] for e in batch])
        (sent if batch else idle).set()

    client.send_heartbeat, client.upload_event_batch = _heartbeat, _upload
    client._running = True
    worker = threading.Thread(target=lambda: asyncio.run(client._sync_worker_loop()), daemon=True)
    worker.start()
    assert idle.wait(5)
    time.sleep(0.2)  # the loop is now in its 60 s sleep
    # Same thread situation as production: the tray's request arrives outside the event loop
    assert core._handle_request_more_time(15)["status"] == "REQUESTED"
    assert sent.wait(5), "the request was held back until the next periodic sync"
    assert uploaded == ["unlock_request"]
    client.stop()
    client.trigger_immediate_sync()
    worker.join(5)
    assert not worker.is_alive()
    client.trigger_immediate_sync()  # loop closed: must not raise into the IPC thread


def test_request_for_more_time_overtakes_a_backlog_of_events(tmp_path):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    core.server_client.device_id, core.server_client.child_id = "d", "c"
    core.server_client._sync_identity()
    for i in range(5):
        core.event_buffer.record_event("domain_query", f"site{i}.com", policy_id="1")
    core._handle_request_more_time(15)
    assert core.event_buffer.get_pending_batch(limit=3)[0]["type"] == "unlock_request"


# ------------------------------------------------------------------ app names
def _event(subject, event_type="app_stop", key="k"):
    from server.schemas.event import EventCreate
    return EventCreate(idempotency_key=key, ts="2026-12-12T05:00:00Z", device_id="d", child_id="c",
                       type=event_type, subject=subject, duration_sec=5, policy_id="1")


@pytest.mark.parametrize("name", [
    "notepad++.exe", "setup (1).exe", "don't starve.exe", "game,2.exe", "50% off!.exe", "a=b@c~1.exe",
    "tiếng việt.exe", "tie\u0302\u0301ng vie\u0323\u0302t.exe", "game™.exe", "[beta] {x}.exe", "helper",
])
def test_server_accepts_every_app_name_the_agent_can_send(name):
    """One refused event blocked the whole batch forever, the child's requests included."""
    from agent.core.event_buffer import normalize_subject
    for kind in ("app_start", "app_stop", "blocked_app"):
        assert _event(normalize_subject(name, kind), kind).subject == name


@pytest.mark.parametrize("name", ["c:\\games\\a.exe", "site.com/a.exe", "a.exe?x=1", "a&b.exe", "a#b.exe",
                                  "http:a.exe", "<b>a.exe", 'a"b.exe', "a|b.exe", "a*.exe", "a\nb.exe", "  "])
def test_server_still_refuses_paths_urls_and_impossible_file_names(name):
    with pytest.raises(ValueError):
        _event(name)


# ------------------------------------------------------------------ approved extra time really unlocks
def _extra_time_setup(policy):
    """A child's PC whose clocks the test controls, with the sync client that gets commands."""
    clock = {"t": 1000.0}
    start = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)
    mgr = ScreenTimeManager(mock_idle_fn=lambda: 0.0, local_tz=timezone.utc,
                            wall_utc_fn=lambda: start + timedelta(seconds=clock["t"] - 1000.0),
                            monotonic_fn=lambda: clock["t"], elapsed_fn=lambda: clock["t"])
    client = sc.AgentServerClient(server_url="https://x.invalid", screen_time_mgr=mgr)
    client.active_policy = policy
    return clock, mgr, client


def _approve(client, command_id):
    assert asyncio.run(client.handle_command_envelope(_signed(client, command_id))) is True


def _policy(limit_min=120, slot="1"):
    return {"daily_limit_weekday_min": limit_min, "daily_limit_weekend_min": limit_min,
            "schedule_matrix_7x48": slot * 336}


def test_approved_time_opens_a_pc_locked_by_the_schedule_for_15_minutes():
    policy = _policy(slot="0")
    clock, mgr, client = _extra_time_setup(policy)
    assert mgr.evaluate_lock_status(policy)[:2] == (True, "OUTSIDE_ALLOWED_SCHEDULE")
    _approve(client, "cmd_1")
    clock["t"] += 14 * 60
    assert mgr.evaluate_lock_status(policy)[0] is False
    assert not mgr.are_controls_paused()  # app and website rules still apply
    clock["t"] += 2 * 60
    assert mgr.evaluate_lock_status(policy)[:2] == (True, "OUTSIDE_ALLOWED_SCHEDULE")


def test_second_approval_extends_the_open_window():
    policy = _policy(slot="0")
    clock, mgr, client = _extra_time_setup(policy)
    _approve(client, "cmd_1")
    clock["t"] += 5 * 60
    _approve(client, "cmd_2")
    clock["t"] += 24 * 60
    assert mgr.evaluate_lock_status(policy)[0] is False
    clock["t"] += 2 * 60
    assert mgr.evaluate_lock_status(policy)[0] is True


def test_approved_time_opens_a_pc_the_parent_locked():
    policy = _policy()
    _, mgr, client = _extra_time_setup(policy)
    asyncio.run(client._execute_command({"command": "LOCK_NOW", "params": {}}))
    assert mgr.evaluate_lock_status(policy)[:2] == (True, "MANUAL_LOCK")
    _approve(client, "cmd_1")
    assert mgr.evaluate_lock_status(policy)[0] is False


def test_approved_time_is_a_full_15_minutes_after_the_limit_was_lowered():
    policy = _policy(limit_min=1)
    clock, mgr, client = _extra_time_setup(policy)
    mgr.used_total_sec = 40 * 60  # used before the parent lowered the limit
    mgr.evaluate_lock_status(policy)
    clock["t"] += 61
    assert mgr.evaluate_lock_status(policy)[:2] == (True, "DAILY_LIMIT_REACHED")
    _approve(client, "cmd_1")
    assert mgr.evaluate_lock_status(policy)[0] is False
    assert mgr.get_remaining_seconds(policy) == 900


def test_approved_time_before_the_limit_is_plain_bonus():
    policy = _policy()
    _, mgr, client = _extra_time_setup(policy)
    _approve(client, "cmd_1")
    assert mgr.bonus_sec == 900 and not mgr.is_parent_paused()
    assert mgr.get_remaining_seconds(policy) == 135 * 60


def test_parent_pin_opens_the_same_locks(tmp_path):
    core = win_service.OGKServiceCore(db_path=str(tmp_path / "agent.db"))
    core.server_client.active_policy = policy = _policy(slot="0")
    core.screen_time_mgr.set_manual_lock(True)
    core._grant_parent_override()
    assert core.screen_time_mgr.evaluate_lock_status(policy)[0] is False
    assert core.screen_time_mgr.manual_lock_active is False


# ------------------------------------------------------------------ tray "Xin thêm giờ"
@pytest.mark.parametrize("answer, tone, heading", [
    ("REQUESTED", "ok", "Đã gửi yêu cầu xin thêm 15 phút"),
    ("NOT_ENROLLED", "warn", "Chưa gửi được yêu cầu"),
    (None, "warn", "Chưa gửi được yêu cầu"),
])
def test_menu_request_tells_the_child_and_ignores_repeated_clicks(monkeypatch, answer, tone, heading):
    from agent.ipc.pipe_protocol import IpcPipeHandler
    from agent.ui import tray_app
    sent, shown, started = [], [], []
    service = IpcPipeHandler(on_request_more_time_fn=lambda m: sent.append(m) or {"status": answer, "minutes": m})
    app = tray_app.TrayApplication(headless=True, ipc_client=SimpleNamespace(
        send_envelope=lambda env: service.handle_envelope(env) if answer else sent.append(15)))
    app.headless = False
    monkeypatch.setattr(tray_app.threading, "Thread",
                        lambda target, daemon: SimpleNamespace(start=lambda: started.append(target)))

    def _window(title, head, tone, width):
        shown.append((tone, head))
        app.request_more_time_from_menu()  # clicked again while the notice is open
        raise RuntimeError("no display in tests")

    monkeypatch.setattr(tray_app.ui_theme, "make_window", _window)
    app.request_more_time_from_menu()
    app.request_more_time_from_menu()
    assert len(started) == 1
    started[0]()
    assert sent == [15] and shown == [(tone, heading)]
    app.request_more_time_from_menu()  # closed: the child may ask again later
    assert len(started) == 2

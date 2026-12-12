"""Windows Service Host for OGK-Agent (FR-F5-09, Section 2 & 3.2).
Runs in Session 0 as LocalSystem. Manages lifecycle of DNS Proxy, App Controller,
Screen Time Engine, IPC Pipe Server, Network/Browser Guards, and Session Launcher.
Supports both SCM Windows Service execution and standalone runner mode.

CLI:
    python agent/service/win_service.py enroll --code <PAIRING_CODE> [--server https://127.0.0.1:8000]
    python agent/service/win_service.py run
"""
import argparse
import asyncio
import hashlib
import logging
import os
import re
import socket
import sys
import threading
import time
import uuid
import httpx
from collections import deque
from typing import Optional, Dict, Any, List

if __package__ in (None, ""):
    # Allow `python agent/service/win_service.py ...` from any working directory
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from branding import APP_NAME

from agent.core.agent_db import AgentDatabase, DEFAULT_AGENT_DB_PATH
from agent.core.event_buffer import EventBuffer
from agent.core.screen_time import ScreenTimeManager, CLOCK_TAMPER_SUBJECT
from agent.core.app_controller import AppController, AppUsageTracker, LOCK_BLOCK_REASON
from agent.core.pin_auth import verify_pin_hash, load_offline_pin_hash
from agent.dns.domain_engine import DomainPolicyEngine
from agent.dns.dns_proxy import DnsProxyServer
from agent.platform.network_guard import NetworkDnsGuard, flush_dns_cache
from agent.platform.browser_policy import BrowserPolicyGuard
from agent.platform.bypass_detector import BypassDetector
from agent.ipc.pipe_protocol import IpcPipeHandler, IpcEnvelope, IpcServer
from agent.service.session_launcher import SessionAgentLauncher
from agent.sync.server_client import AgentServerClient, CertificatePinError

logger = logging.getLogger("OGK.WinService")

DEFAULT_SERVER_URL = "http://127.0.0.1:8000"
DEFAULT_ENROLL_SERVER_URL = "https://127.0.0.1:8000"

QUOTA_WARNINGS = ("warn_10m", "warn_5m", "warn_1m")
RECENT_BLOCKS_MAX = 20
ASYNC_RESTART_DELAY_SEC = 5.0
DNS_RETRY_SEC = 60.0
BLOCK_NOTIFY_COOLDOWN_SEC = 30.0      # same website is announced at most once per window
# Apps: short window. Just long enough to merge one launch (Chrome starts many processes,
# all closed in the same scan) into one notice; a child who reopens the app is told again.
APP_BLOCK_NOTIFY_COOLDOWN_SEC = 5.0
LOCK_NOTIFY_COOLDOWN_SEC = 300.0      # one notice per lock, not one per closed program
LOCK_NOTICE_KEY = "__screen_time_lock__"
TRAY_LIVENESS_TIMEOUT_SEC = 15.0      # tray polls every 2s; silence this long = tray gone
PIN_MAX_FAILURES = 5
PIN_LOCKOUT_SEC = 900                 # 15 minutes
OVERRIDE_BONUS_SEC = 900              # +15 minutes
BYPASS_SCAN_INTERVAL_SEC = 30.0       # periodic VPN / proxy / DoT scan (M3)
BYPASS_EVENT_COOLDOWN_SEC = 300.0     # record each bypass type at most once per 5 min
# Events that are not about an app or a domain use this neutral subject
SYSTEM_SUBJECT = "system"

_IS_WINDOWS = sys.platform == "win32"
if _IS_WINDOWS:
    try:
        import win32serviceutil
        import win32service
        import win32event
        import servicemanager
    except ImportError:
        pass


class OGKServiceCore:
    """Core daemon managing all agent subcomponents and life-cycle."""

    def __init__(self, db_path: str = DEFAULT_AGENT_DB_PATH, server_url: Optional[str] = None):
        self.db = AgentDatabase(db_path)
        saved = self.db.get_device_credentials() or {}
        self.server_url = (
            server_url
            or saved.get("server_url")
            or os.getenv("OGK_SERVER_URL")
            or DEFAULT_SERVER_URL
        )
        self.running = False

        # Child-facing notification state shared between worker threads and IPC
        self._state_lock = threading.Lock()
        self._recent_blocks: deque = deque(maxlen=RECENT_BLOCKS_MAX)
        self._last_block_notified: Dict[str, float] = {}
        self._pending_warning: Optional[str] = None
        self._last_tray_poll_monotonic: float = time.monotonic()
        self._reported_foreground_app: Optional[tuple] = None
        self._last_bypass_logged: Dict[str, float] = {}
        self._pin_failures: int = 0
        self._pin_locked_until_monotonic: float = 0.0

        # Core subsystems
        self.event_buffer = EventBuffer(db=self.db)
        self.screen_time_mgr = ScreenTimeManager(db=self.db)
        self.app_controller = AppController(
            event_buffer=self.event_buffer,
            on_blocked_callback=self._note_app_block,
        )
        self.app_usage_tracker = AppUsageTracker(event_buffer=self.event_buffer)
        self.domain_engine = DomainPolicyEngine()
        self.domain_engine.is_paused = self.screen_time_mgr.are_controls_paused
        self._controls_were_paused: bool = False
        self.dns_proxy = DnsProxyServer(
            engine=self.domain_engine, host="127.0.0.1", port=53,
            event_buffer=self.event_buffer,
            on_blocked_callback=self._note_block,
            listen_ipv6=True,
        )
        self.net_guard = NetworkDnsGuard(db=self.db)
        self.browser_guard = BrowserPolicyGuard(db=self.db)
        self.bypass_detector = BypassDetector(event_buffer=self.event_buffer)

        # Server sync client (loads device_id / child_id / tokens from agent.db if paired)
        self.server_client = AgentServerClient(
            server_url=self.server_url,
            event_buffer=self.event_buffer,
            screen_time_mgr=self.screen_time_mgr,
            app_controller=self.app_controller,
            domain_engine=self.domain_engine,
            db=self.db,
            on_lock_now_callback=self._on_lock_now,
            on_revoked_callback=self._on_device_revoked,
        )
        # True while enforcement is released because the parent unpaired this device
        self._released_after_unpair: bool = self.server_client.revoked

        # Session launcher (enforcing No-Stealth-Mode)
        self.session_launcher = SessionAgentLauncher(
            on_unprotected_halt_callback=self._handle_unprotected_halt
        )

        # IPC Handler & Server
        self.ipc_handler = IpcPipeHandler(
            get_status_fn=self._get_session_status,
            on_request_more_time_fn=self._handle_request_more_time,
            verify_pin_fn=self._verify_parent_pin,
            on_tray_ready_fn=self._on_tray_ready,
            on_user_activity_fn=self._on_user_activity,
            get_health_fn=self._get_agent_health,
        )
        self.ipc_server = IpcServer(self.ipc_handler)

        self._dns_task: Optional[asyncio.Task] = None
        self._async_loop: Optional[asyncio.AbstractEventLoop] = None

    # ------------------------------------------------------------------ helpers
    def _record_event_safe(self, event_type: str, subject: str, duration_sec: int = 0) -> bool:
        """Records a 7-field event; never raises (e.g. device not enrolled yet)."""
        try:
            self.event_buffer.record_event(
                event_type=event_type,
                subject=subject,
                policy_id=str(self.server_client.current_policy_version),
                duration_sec=max(0, int(duration_sec)),
            )
            return True
        except Exception as e:
            logger.debug("Could not record %s event: %s", event_type, e)
            return False

    def _note_app_block(self, subject: str, reason: str) -> None:
        """App Controller callback: a blocked app is announced again after a few seconds."""
        self._note_block(subject, reason, subject_cooldown=APP_BLOCK_NOTIFY_COOLDOWN_SEC)

    def _note_block(self, subject: str, reason: str,
                    subject_cooldown: float = BLOCK_NOTIFY_COOLDOWN_SEC) -> None:
        """Queues a block notice (exe name or eTLD+1 + reason) for the Tray UI so that
        nothing is ever blocked silently (FR-F2-02)."""
        if not subject:
            return
        now = time.monotonic()
        # A lock closes many programs at once: one notice for the lock, not one per program
        is_lock = reason == LOCK_BLOCK_REASON
        key = LOCK_NOTICE_KEY if is_lock else subject
        cooldown = LOCK_NOTIFY_COOLDOWN_SEC if is_lock else subject_cooldown
        with self._state_lock:
            last = self._last_block_notified.get(key)
            if last is not None and now - last < cooldown:
                return
            if len(self._last_block_notified) > 256:
                self._last_block_notified.clear()
            self._last_block_notified[key] = now
            self._recent_blocks.append({
                "subject": subject,
                "reason": reason or "",
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })

    def _evaluate_lock(self, policy: dict):
        """evaluate_lock_status() hands out each 10/5/1-minute warning only once, so latch
        it here for the Tray UI and log the quota_warning event exactly once."""
        is_locked, reason, warning = self.screen_time_mgr.evaluate_lock_status(policy)
        if warning in QUOTA_WARNINGS:
            with self._state_lock:
                self._pending_warning = warning
            remaining = self.screen_time_mgr.get_remaining_seconds(policy)
            self._record_event_safe("quota_warning", SYSTEM_SUBJECT, duration_sec=max(0, remaining))
        return is_locked, reason, warning

    def _get_session_status(self) -> dict:
        """Returns session status for OGK-Tray display (polled every ~2s)."""
        self._last_tray_poll_monotonic = time.monotonic()
        policy = self.server_client.active_policy
        halted = self.session_launcher.is_unprotected_halt

        daily_limit_sec = max(0, int(self.screen_time_mgr.get_daily_limit_seconds(policy)))
        is_parent_paused = self.screen_time_mgr.is_parent_paused()
        parent_pause_remaining_sec = self.screen_time_mgr.get_parent_pause_remaining_seconds()
        # Never leak the 999999 parent-pause sentinel into Tray remaining_sec display.
        if is_parent_paused:
            remaining_sec = max(0, daily_limit_sec - self.screen_time_mgr.used_total_sec)
        else:
            remaining_sec = max(0, self.screen_time_mgr.get_remaining_seconds(policy))
        is_locked, reason, warning = self._evaluate_lock(policy)

        with self._state_lock:
            pending = self._pending_warning
            self._pending_warning = None
            # Delivered once: the queue is emptied as soon as the Tray has fetched it
            recent_blocks: List[Dict[str, Any]] = list(self._recent_blocks)
            self._recent_blocks.clear()
        if warning is None:
            warning = pending

        if halted:
            # Nothing is enforced while halted; say so honestly
            is_locked, reason, warning = False, "UNPROTECTED_HALT", None
        elif self.server_client.revoked:
            # Unpaired by the parent: no limits apply any more
            is_locked, reason, warning = False, "UNPAIRED", None

        try:
            summary = self.db.get_today_usage_summary(limit=5)
        except Exception as e:
            logger.debug("Could not build usage summary: %s", e)
            summary = {"top_apps": [], "top_domains": [], "blocked_today": 0, "recent_blocks": []}

        return {
            "used_total_sec": self.screen_time_mgr.used_total_sec,
            "daily_limit_sec": daily_limit_sec,
            "bonus_sec": max(0, int(self.screen_time_mgr.bonus_sec)),
            "remaining_sec": remaining_sec,
            "is_locked": is_locked,
            "lock_reason": reason,
            "warning": warning,
            "is_parent_paused": is_parent_paused,
            "parent_pause_remaining_sec": parent_pause_remaining_sec,
            "unprotected_halt": halted,
            "tray_registered": self.session_launcher.is_tray_registered,
            "enrolled": bool(self.server_client.device_id),
            "recent_blocks": recent_blocks,
            "top_apps": summary.get("top_apps", []),
            "top_domains": summary.get("top_domains", []),
            "blocked_today": int(summary.get("blocked_today", 0)),
            "today_blocks": summary.get("recent_blocks", []),
        }

    def _get_agent_health(self) -> dict:
        """Start-up progress and connection status shown by the installer and the tray's
        "Trạng thái kết nối" (no side effects, no usage data, no tokens: only the server's
        host name and the last 6 characters of the device id)."""
        client = self.server_client
        return {
            "server_host": _host_of(getattr(client, "server_url", "")),
            "device_short": (client.device_id or "")[-6:],
            "last_heartbeat_at": float(getattr(client, "last_heartbeat_at", 0.0) or 0.0),
            "tray_registered": self.session_launcher.is_tray_registered,
            "unprotected_halt": self.session_launcher.is_unprotected_halt,
            "dns_proxy_running": bool(getattr(self.dns_proxy, "is_running", False)),
            "enrolled": bool(client.device_id),
            "server_online": bool(getattr(client, "last_heartbeat_ok", False)),
            "ws_connected": bool(getattr(client, "ws_connected", False)),
        }

    def _handle_request_more_time(self, minutes: int) -> dict:
        """Records unlock_request event to send to parent dashboard."""
        try:
            minutes = max(1, min(int(minutes), 120))
        except (TypeError, ValueError):
            minutes = 15
        recorded = self._record_event_safe(
            "unlock_request", f"request_{minutes}m", duration_sec=minutes * 60
        )
        if recorded:
            # The child is waiting for an answer: do not hold this back until the next 60 s sync
            self.server_client.trigger_immediate_sync()
        return {"status": "REQUESTED" if recorded else "NOT_ENROLLED", "minutes": minutes}

    def _verify_parent_pin(self, pin: str) -> bool:
        """Verifies the parent offline PIN against the stored Argon2id hash.
        No default PIN exists. Serialized under _state_lock to prevent concurrent brute-force races."""
        with self._state_lock:
            now = time.monotonic()
            if now < self._pin_locked_until_monotonic:
                logger.warning("Parent PIN entry is temporarily locked after repeated failures.")
                return False

            pin_hash = load_offline_pin_hash(self.db)
            if not pin_hash:
                logger.warning("No parent PIN is configured for this device; offline unlock unavailable.")
                return False

            if verify_pin_hash(pin, pin_hash):
                self._pin_failures = 0
                should_grant = True
            else:
                self._pin_failures += 1
                if self._pin_failures >= PIN_MAX_FAILURES:
                    self._pin_failures = 0
                    self._pin_locked_until_monotonic = now + PIN_LOCKOUT_SEC
                should_grant = False

        if should_grant:
            self._grant_parent_override()
            return True
        return False

    def _grant_parent_override(self, seconds: int = OVERRIDE_BONUS_SEC) -> None:
        """Parent authorised locally: unlock temporarily / add 15 minutes, and log it."""
        policy = self.server_client.active_policy
        _, reason, _ = self.screen_time_mgr.evaluate_lock_status(policy)
        self.screen_time_mgr.set_manual_lock(False)
        if reason in ("OUTSIDE_ALLOWED_SCHEDULE", "MANUAL_LOCK"):
            # Extra quota would not lift these locks: open a temporary window instead
            self.screen_time_mgr.activate_parent_pause(seconds)
        else:
            self.screen_time_mgr.add_bonus_time(seconds)
        self._record_event_safe("override_granted", SYSTEM_SUBJECT, duration_sec=seconds)

    def _on_user_activity(self, payload: Dict[str, Any]) -> None:
        """Idle seconds, lock state, and foreground app of the child's session, reported by OGK-Tray."""
        self.screen_time_mgr.report_user_activity(
            payload.get("idle_sec"), payload.get("session_locked")
        )
        fg_app = payload.get("foreground_app")
        if isinstance(fg_app, str) and fg_app.strip():
            with self._state_lock:
                self._reported_foreground_app = (fg_app.strip(), time.monotonic())

    def _current_foreground_app(self) -> Optional[str]:
        """Returns the foreground app reported by OGK-Tray (fresh within 15s), or reads it
        directly when running in an interactive desktop session."""
        with self._state_lock:
            reported = self._reported_foreground_app
        if reported is not None:
            app_name, at_mono = reported
            if 0.0 <= (time.monotonic() - at_mono) <= 15.0:
                return app_name
        if not _IS_WINDOWS or os.getenv("OGK_TESTING") == "1":
            return None
        try:
            from agent.core.app_controller import get_process_session_id
            sid = get_process_session_id(os.getpid())
            if sid is not None and sid != 0:
                from agent.ui.tray_app import get_foreground_app_name
                return get_foreground_app_name()
        except Exception:
            pass
        return None

    def _check_bypass_vectors(self) -> Dict[str, Any]:
        """Scans for VPN adapters, system proxy, and DoT (port 853) and logs events with cooldown."""
        result = self.bypass_detector.scan_all_bypass_vectors()
        if not result.get("has_bypass"):
            return result
        now = time.monotonic()
        subjects = []
        if result.get("vpn_adapters"):
            subjects.append("bypass_vpn")
        proxy_info = result.get("system_proxy") or {}
        if proxy_info.get("enabled") or proxy_info.get("pac_url"):
            subjects.append("bypass_proxy")
        if result.get("dot_connections"):
            subjects.append("bypass_dot")
        for subj in subjects:
            last = self._last_bypass_logged.get(subj)
            if last is None or (now - last) >= BYPASS_EVENT_COOLDOWN_SEC:
                self._last_bypass_logged[subj] = now
                self._record_event_safe("quota_warning", subj, duration_sec=0)
        return result

    # ------------------------------------------------------------------ no-stealth guardrail
    def _on_tray_ready(self) -> None:
        """Tray confirmed its icon is visible. Resumes protection if we were halted."""
        was_halted = self.session_launcher.is_unprotected_halt
        if was_halted:
            self.dns_proxy.record_events = True
            self.server_client.upload_paused = False
        self._last_tray_poll_monotonic = time.monotonic()
        session_id = getattr(getattr(self, "ipc_handler", None), "last_tray_session_id", None)
        if not self.session_launcher.mark_tray_ready(session_id=session_id):
            return  # a tray of a user who is no longer at the screen
        if was_halted and self.running:
            logger.info("Tray UI is visible again: resuming protection.")
            self._apply_protection()

    def _check_tray_liveness(self) -> bool:
        """A registered tray that stopped polling is gone (killed / crashed): un-register it
        so the launcher retries and, failing that, falls back to UNPROTECTED_HALT."""
        if not self.session_launcher.is_tray_registered:
            return False
        if time.monotonic() - self._last_tray_poll_monotonic <= TRAY_LIVENESS_TIMEOUT_SEC:
            return True
        logger.warning("Tray UI stopped responding; marking it disconnected.")
        self.session_launcher.mark_tray_disconnected()
        return False

    def _handle_unprotected_halt(self) -> None:
        """Invoked when Tray UI cannot be displayed after 3 attempts (FR-F5-09)."""
        logger.critical("UNPROTECTED_HALT active: Halting blocking and locking to prevent stealth monitoring.")
        # Nothing is recorded or sent while the child cannot see the tray icon
        self.dns_proxy.record_events = False
        self.server_client.upload_paused = True
        # Release everything OGK changed on the system: adapter DNS and browser DoH policy
        try:
            self.net_guard.restore_original_dns()
        except Exception as e:
            logger.error("Failed restoring DNS during UNPROTECTED_HALT: %s", e)
        try:
            self.browser_guard.restore_browser_policies()
        except Exception as e:
            logger.error("Failed restoring browser policies during UNPROTECTED_HALT: %s", e)
        # Clear manual locks and close any open app usage segment
        self.screen_time_mgr.set_manual_lock(False)
        self.app_usage_tracker.flush()

    def _on_device_revoked(self) -> None:
        """The parent removed this device on the dashboard: release every restriction and
        put adapter DNS and browser policies back the way they were."""
        self._released_after_unpair = True
        self.screen_time_mgr.set_manual_lock(False)

        def _restore() -> None:
            try:
                self.net_guard.restore_original_dns()
            except Exception as e:
                logger.error("Failed restoring DNS after unpairing: %s", e)
            try:
                self.browser_guard.restore_browser_policies()
            except Exception as e:
                logger.error("Failed restoring browser policies after unpairing: %s", e)

        # netsh / registry work must not stall the event loop that answers DNS queries
        threading.Thread(target=_restore, daemon=True).start()

    def _apply_protection(self) -> None:
        """Snapshots the system state, then applies DoH-off and the DNS lock."""
        if self.server_client.revoked:
            logger.info("Device is unpaired: system settings are left untouched.")
            # A reboot while _on_device_revoked was restoring leaves snapshots behind:
            # finish putting DNS / browser policies back now
            try:
                pending = [kind for kind in ("NETWORK_DNS", "BROWSER_REGISTRY")
                           if self.db.has_active_snapshot(kind)]
            except Exception:
                pending = []
            if pending:
                logger.info("Finishing the restore interrupted by a restart: %s", ", ".join(pending))
                self._on_device_revoked()
            return
        # 1. System Snapshots (an existing un-restored snapshot is never overwritten)
        self.net_guard.capture_and_save_snapshot()
        self.browser_guard.capture_and_save_snapshot()

        # 2. Enforce Browser DoH disable
        self.browser_guard.enforce_disable_doh()

        # 3. Point the adapters at 127.0.0.1 ONLY once our proxy really answers on port 53.
        #    Locking first and starting the proxy later meant a proxy that failed to start
        #    (port taken, no permission) left the whole PC without DNS.
        if getattr(self.dns_proxy, "is_running", False):
            self._lock_dns_to_proxy()
        else:
            logger.info("DNS proxy not running yet: adapter DNS stays unchanged for now.")

    def _lock_dns_to_proxy(self) -> None:
        """Proxy is up: give it the network's own resolvers as fallback, then lock DNS."""
        if self.server_client.revoked:
            return
        self._refresh_upstreams()
        self.net_guard.lock_ipv6 = bool(getattr(self.dns_proxy, "ipv6_active", False))
        self.net_guard.lock_dns_to_loopback()

    def _controls_paused(self) -> bool:
        """Parent pause state; DNS answers cached under the other state are dropped when it
        changes, so blocked sites open at once and are filtered again at once."""
        paused = self.screen_time_mgr.are_controls_paused()
        if paused != self._controls_were_paused:
            self._controls_were_paused = paused
            self.dns_proxy.cache.clear()
            flush_dns_cache()
        return paused

    def _refresh_upstreams(self) -> None:
        """Fallback resolvers: those of the network the PC is on now, then the original ones.
        A laptop that moved from home to school must not keep asking the home router."""
        self.dns_proxy.set_extra_upstreams(list(dict.fromkeys(
            [*self.net_guard.current_dhcp_upstreams(), *self.net_guard.original_upstreams()])))

    def _release_dead_dns_lock(self) -> None:
        """No proxy is answering: adapters left on 127.0.0.1 would have no Internet at all."""
        try:
            if self.net_guard.restore_if_locked():
                logger.warning("DNS proxy was down while adapters pointed at it: DNS restored.")
        except Exception as e:
            logger.error("Failed releasing the DNS lock: %s", e)

    def start(self) -> None:
        """Initializes subsystems and starts loops."""
        logger.info("Starting OGK Service Core...")
        self.running = True
        self.net_guard.shutting_down = False
        self._last_tray_poll_monotonic = time.monotonic()

        # IPC first: the tray can confirm its icon (TRAY_READY) while the snapshots and
        # registry work below are still running, instead of waiting for them
        self.ipc_server.start()

        # Snapshot, DoH-off (the DNS lock itself waits for a running proxy)
        self._apply_protection()

        # 5. Start background async loop for DNS Proxy & Sync Client
        self._async_thread = threading.Thread(target=self._run_async_worker, daemon=True)
        self._async_thread.start()

        # 6. Start synchronous monitoring loop (Process scanner, Screen time tick, Session check)
        self._monitor_thread = threading.Thread(target=self._run_monitoring_loop, daemon=True)
        self._monitor_thread.start()

    def _on_lock_now(self) -> None:
        """Handles immediate LOCK_NOW workstation locking when running in an interactive session."""
        if self.session_launcher.is_unprotected_halt:
            return
        self._record_event_safe("locked", SYSTEM_SUBJECT, duration_sec=0)
        if not _IS_WINDOWS or os.getenv("OGK_TESTING") == "1":
            return
        try:
            from agent.core.app_controller import get_process_session_id
            sid = get_process_session_id(os.getpid())
            if sid is not None and sid != 0:
                import ctypes
                ctypes.windll.user32.LockWorkStation()
        except Exception as e:
            logger.debug("Direct LockWorkStation skipped: %s", e)

    def _run_async_worker(self) -> None:
        """Keeps the async loop alive: if it ever dies, DNS is given back first, then retried."""
        while self.running:
            try:
                self._run_async_loop()
                return
            except Exception as e:
                logger.exception("Async worker crashed: %s", e)
            self.net_guard.shutting_down = True  # a lock still in progress must not outlive this
            self.dns_proxy.release_after_crash()
            self._discard_async_loop()
            if not self.running:
                return
            self._release_dead_dns_lock()
            self.server_client.reset_connections()
            time.sleep(ASYNC_RESTART_DELAY_SEC)
            self.net_guard.shutting_down = False
            if not self.running:  # stop() came in between
                self.net_guard.shutting_down = True

    def _discard_async_loop(self) -> None:
        """Best-effort end of a crashed loop: lets its tasks close their sockets."""
        loop = self._async_loop
        if loop is None or loop.is_closed():
            return
        try:
            tasks = asyncio.all_tasks(loop)
            for task in tasks:
                task.cancel()
            if tasks:
                loop.run_until_complete(asyncio.wait(tasks, timeout=2.0))
        except Exception as e:
            logger.debug("Crashed loop could not finish its tasks: %s", e)
        try:
            loop.close()
        except Exception as e:
            logger.debug("Crashed loop could not be closed: %s", e)

    def _run_async_loop(self) -> None:
        """Runs the asyncio loop for DNS Proxy, Heartbeat, and WebSocket."""
        if _IS_WINDOWS and hasattr(asyncio, "SelectorEventLoop"):
            # SelectorEventLoop avoids CPython's ProactorEventLoop UDP _loop_reading
            # termination on WSAECONNRESET while supporting UDP, TCP, httpx and websockets.
            self._async_loop = asyncio.SelectorEventLoop()
        else:
            self._async_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._async_loop)

        async def _main_async():
            # Start DNS Proxy; only a running proxy may take over the adapters' DNS
            proxy_ok = await self.dns_proxy.start()
            # Heartbeat / policy / WebSocket start now: they do not touch adapter DNS, so
            # they need not wait for the netsh calls of the lock (seconds on a VM)
            await self.server_client.start()
            await _lock_or_release(proxy_ok)
            # Keep loop active; a program that held port 53 at boot may let go of it later
            last_try = time.monotonic()
            while self.running:
                await asyncio.sleep(1.0)
                if not self.dns_proxy.is_running and time.monotonic() - last_try >= DNS_RETRY_SEC:
                    proxy_ok = await self.dns_proxy.start()
                    await _lock_or_release(proxy_ok)
                    last_try = time.monotonic()
            self.dns_proxy.stop()
            self.server_client.stop()

        async def _lock_or_release(proxy_ok: bool) -> None:
            if proxy_ok:
                if self.running and not self.session_launcher.is_unprotected_halt:
                    await asyncio.get_running_loop().run_in_executor(None, self._lock_dns_to_proxy)
            else:
                conflict = self.dns_proxy.conflict_info or {}
                logger.error(
                    "EX-01: DNS proxy could not start (port 53 held by '%s', PID %s). "
                    "Adapter DNS left untouched so the PC keeps Internet access; website "
                    "filtering is unavailable until this is fixed.",
                    conflict.get("process_name", "unknown"), conflict.get("pid"))
                # After a crash the adapters may still be locked from the previous run
                await asyncio.get_running_loop().run_in_executor(None, self._release_dead_dns_lock)

        self._async_loop.run_until_complete(_main_async())

    def _run_monitoring_loop(self) -> None:
        """Runs periodic checks using time.monotonic() so backwards clock jumps never freeze enforcement."""
        last_scan_time = 0.0
        last_launcher_time = 0.0
        last_tamper_check_time = 0.0
        last_bypass_check_time = 0.0

        while self.running:
            try:
                now = time.monotonic()

                # If UNPROTECTED_HALT is active, do not enforce limits
                if self.session_launcher.is_unprotected_halt:
                    self.app_usage_tracker.flush()
                    time.sleep(1.0)
                    continue

                # Unpaired by the parent: enforce nothing until the device is paired again
                if self.server_client.revoked:
                    self.app_usage_tracker.flush()
                    self._released_after_unpair = True
                    if last_launcher_time == 0.0 or (now - last_launcher_time) >= 3.0:
                        last_launcher_time = now
                        self.session_launcher.trigger_launch_if_needed()
                    time.sleep(1.0)
                    continue
                if self._released_after_unpair:
                    logger.info("Device paired again: resuming protection.")
                    self._released_after_unpair = False
                    self._apply_protection()

                # 0. A tray that stopped polling no longer counts as visible
                self._check_tray_liveness()

                # Session launcher (every 3s) before the process scan, so the very first
                # pass shows the tray without waiting for a full process enumeration
                if last_launcher_time == 0.0 or (now - last_launcher_time) >= 3.0:
                    last_launcher_time = now
                    self.session_launcher.trigger_launch_if_needed()

                # 1. Tick screen time (every ~1s); each running app category has its own counter
                self.screen_time_mgr.tick(
                    active_categories=self.app_controller.last_running_categories
                )
                if self.screen_time_mgr.pop_tamper_event():
                    # Clock changed by hand: quota is unaffected (monotonic), but it is logged
                    self._record_event_safe("quota_warning", CLOCK_TAMPER_SUBJECT)

                # 2. Check lock status
                policy = self.server_client.active_policy
                is_locked, reason, warning = self._evaluate_lock(policy)

                # 2b. Track active foreground app usage (emits app_start / app_stop for F3 reports)
                usage_active = (
                    not is_locked
                    and not self.screen_time_mgr.is_session_locked
                    and not self.screen_time_mgr.manual_lock_active
                    and not self.screen_time_mgr.is_parent_paused()
                    and self.screen_time_mgr.get_idle_seconds() <= 300.0
                )
                self.app_usage_tracker.update(
                    self._current_foreground_app(),
                    is_active=usage_active,
                    policy_id=str(self.server_client.current_policy_version),
                )

                # 3. Process scan & enforcement (every 2s), resting during a parent pause
                if not self._controls_paused() and (last_scan_time == 0.0 or (now - last_scan_time) >= 2.0):
                    last_scan_time = now
                    app_rules = policy.get("app_rules", [])
                    cat_quotas = policy.get("category_quotas", {})
                    self.app_controller.scan_and_enforce(
                        app_rules=app_rules,
                        category_quotas=cat_quotas,
                        category_used=self.screen_time_mgr.category_used_sec,
                        is_locked=is_locked,
                        policy_id=str(self.server_client.current_policy_version)
                    )

                # 5. Anti-tamper DNS check (every 10s), only while our proxy is answering
                if (last_tamper_check_time == 0.0 or (now - last_tamper_check_time) >= 10.0) and self.dns_proxy.is_running:
                    last_tamper_check_time = now
                    self.net_guard.check_and_enforce_anti_tamper()
                    self._refresh_upstreams()

                # 6. Bypass vector scan (VPN / System Proxy / DoT port 853, every 30s)
                if last_bypass_check_time == 0.0 or (now - last_bypass_check_time) >= BYPASS_SCAN_INTERVAL_SEC:
                    last_bypass_check_time = now
                    self._check_bypass_vectors()

                time.sleep(1.0)
            except Exception as e:
                logger.error("Error in service monitoring loop: %s", e)
                time.sleep(1.0)

    def stop(self) -> None:
        """Clean shutdown and rollback (joins worker threads first so they cannot re-lock DNS)."""
        logger.info("Stopping OGK Service Core...")
        self.running = False
        self.net_guard.shutting_down = True  # a lock still in progress must not outlive the restore

        # Wait briefly for monitoring & async loops to exit before restoring DNS
        for attr in ("_monitor_thread", "_async_thread"):
            th = getattr(self, attr, None)
            if th is not None and th.is_alive() and th is not threading.current_thread():
                th.join(timeout=3.0)

        self.app_usage_tracker.flush()

        # Stop IPC server
        if hasattr(self, "ipc_server") and self.ipc_server:
            self.ipc_server.stop()

        # Clean rollback: restore original DNS and browser policies
        self.net_guard.restore_original_dns()
        self.browser_guard.restore_browser_policies()
        logger.info("OGK Service Core safely stopped and system restored.")


if _IS_WINDOWS and "win32serviceutil" in sys.modules:
    class OGKWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OGKService"
        _svc_display_name_ = f"{APP_NAME} Service"
        _svc_description_ = f"{APP_NAME} Service (Screen Time & Policy Engine)"

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.core = OGKServiceCore()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            # Stop core & restore DNS BEFORE signalling SvcDoRun to exit
            self.core.stop()
            win32event.SetEvent(self.stop_event)

        def SvcDoRun(self):
            if not acquire_agent_single_instance():
                logger.info("An Echo Kiddo agent is already running; service exits.")
                return
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, "")
            )
            self.core.start()
            win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)


AGENT_MUTEX_NAME = "Global\\EchoKiddoAgent"
_agent_mutex = None  # held for the life of the process; Windows frees it on exit


def acquire_agent_single_instance() -> bool:
    """One agent per machine. The logon task, a manual start and a legacy OGKService could
    otherwise each run an agent, and each agent's session launcher starts its own tray
    (a second icon) and fights for port 53. Fails open: an unknown state never stops
    the only agent from running."""
    global _agent_mutex
    if not _IS_WINDOWS or os.getenv("OGK_TESTING") == "1":
        return True
    try:
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        handle = kernel32.CreateMutexW(None, False, AGENT_MUTEX_NAME)
        err = ctypes.get_last_error()
        if not handle:
            # ERROR_ACCESS_DENIED: the mutex exists and belongs to an agent running as SYSTEM
            return err != 5
        if err == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(ctypes.c_void_p(handle))
            return False
        _agent_mutex = handle
    except Exception as e:
        logger.debug("Agent single-instance check skipped: %s", e)
    return True


def _install_console_close_handler(core: "OGKServiceCore") -> None:
    """Dev `run` mode: closing the console window, logging off or shutting down must
    still restore the adapters' DNS, or the PC is left pointing at a dead 127.0.0.1."""
    if not _IS_WINDOWS:
        return
    try:
        import win32api
        import win32con

        def _handler(ctrl_type):
            if ctrl_type in (win32con.CTRL_C_EVENT, win32con.CTRL_BREAK_EVENT,
                             win32con.CTRL_CLOSE_EVENT, win32con.CTRL_LOGOFF_EVENT,
                             win32con.CTRL_SHUTDOWN_EVENT):
                try:
                    core.stop()
                finally:
                    if ctrl_type in (win32con.CTRL_C_EVENT, win32con.CTRL_BREAK_EVENT):
                        os._exit(0)
                return True
            return False

        win32api.SetConsoleCtrlHandler(_handler, True)
    except Exception as e:
        logger.debug("Console close handler unavailable: %s", e)


def configure_scm_recovery(service_name: str = "OGKService") -> bool:
    """Configures Windows SCM recovery actions (restart service after 1 minute on crash)."""
    if not _IS_WINDOWS:
        return False
    try:
        import subprocess
        cmd = ["sc.exe", "failure", service_name, "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/60000"]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        logger.info("SCM recovery configuration for %s: %s", service_name, res.stdout.strip())
        return res.returncode == 0
    except Exception as e:
        logger.warning("Could not configure SCM recovery: %s", e)
        return False


# ---------------------------------------------------------------------- enrollment CLI
def compute_device_fingerprint() -> str:
    """Stable, non-reversible device fingerprint (SHA-256 hex, 64 chars)."""
    raw = f"{socket.gethostname()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _host_of(url: str) -> str:
    """Host name only (no scheme, path, query or credentials) for status displays."""
    from urllib.parse import urlsplit
    try:
        return urlsplit(url or "").hostname or ""
    except ValueError:
        return ""


def _say(message: str) -> None:
    try:
        print(message)
    except UnicodeEncodeError:
        print(message.encode("ascii", "replace").decode("ascii"))


def pair_device(
    code: str,
    server_url: Optional[str] = None,
    db_path=None,
    http_client=None,
    device_name: Optional[str] = None,
    pinned_cert_fingerprint: Optional[str] = None,
) -> AgentServerClient:
    """Enroll and persist the device, surfacing failures to the installer or CLI."""
    code = (code or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{8}", code):
        raise ValueError("Mã ghép đôi phải gồm đúng 8 chữ cái hoặc chữ số.")

    url = (server_url or os.getenv("OGK_SERVER_URL") or DEFAULT_ENROLL_SERVER_URL).rstrip("/")
    db = AgentDatabase(db_path if db_path is not None else DEFAULT_AGENT_DB_PATH)
    client = AgentServerClient(server_url=url, db=db, http_client=http_client,
                               pinned_cert_fingerprint=pinned_cert_fingerprint)
    if client.pinned_cert_fingerprint:
        pin = client.pinned_cert_fingerprint.replace(":", "").replace(" ", "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", pin) or not url.lower().startswith("https://"):
            raise ValueError("Dấu vân tay SHA-256 cần 64 ký tự hex và URL HTTPS.")

    async def _go():
        try:
            return await client.enroll(
                pairing_code=code,
                device_fingerprint=compute_device_fingerprint(),
                device_name=device_name,
            )
        finally:
            if http_client is None and client._http_client is not None:
                await client._http_client.aclose()

    try:
        asyncio.run(_go())
    except CertificatePinError as exc:
        raise RuntimeError("Chứng chỉ của server không khớp dấu vân tay SHA-256 đã nhập.") from exc
    except (TimeoutError, httpx.TimeoutException) as exc:
        raise RuntimeError("Server không phản hồi kịp. Kiểm tra URL và kết nối mạng.") from exc
    except httpx.ConnectError as exc:
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            raise RuntimeError("Chứng chỉ HTTPS không hợp lệ với địa chỉ này. Với server lab, "
                               "kiểm tra URL và nhập SHA-256 từ certs/pinned_cert.sha256 của server.") from exc
        raise RuntimeError(f"Không kết nối được với {url}. Kiểm tra server và cổng. "
                           "127.0.0.1 chỉ dùng khi server chạy trên chính máy này.") from exc
    return client


def run_enroll_cli(code: str, server_url=None, db_path=None, http_client=None, device_name=None,
                   parent_pin: Optional[str] = None) -> int:
    # Re-pairing a PC the parent protected with a PIN would hand it to another account:
    # the CLI needs the same PIN as the installer window (F4)
    from agent import install_core
    pin_hash = install_core.parent_pin_hash(str(db_path) if db_path else None)
    if pin_hash and not install_core.check_uninstall_pin(parent_pin or "", pin_hash):
        _say("Thiet bi nay da co ma PIN phu huynh: them --pin <PIN> de ghep doi lai.")
        return 3
    try:
        client = pair_device(code, server_url, db_path, http_client, device_name)
    except ValueError as e:
        _say(str(e))
        return 2
    except Exception as e:
        _say(f"Ghep doi that bai: {e}")
        return 1

    # Never print tokens or secrets
    _say(f"Ghep doi thanh cong. device_id={client.device_id} child_id={client.child_id}")
    if client.active_policy:
        _say(f"Da xac minh chu ky va ap dung chinh sach phien ban {client.current_policy_version}.")
    else:
        _say("Canh bao: chinh sach ban dau khong qua duoc buoc xac minh chu ky HMAC.")
    return 0


def _build_enroll_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="win_service.py enroll",
        description=f"Pair this device with {APP_NAME} using the 8-character pairing code.",
    )
    parser.add_argument("--code", required=True, help="8-character pairing code (valid for 10 minutes)")
    parser.add_argument("--server", default=None, help=f"Server URL (default: {DEFAULT_ENROLL_SERVER_URL})")
    parser.add_argument("--db", default=None, help="Path to agent.db (default: %%PROGRAMDATA%%\\OGK\\agent.db)")
    parser.add_argument("--name", default=None, help="Device name shown to the parent (default: hostname)")
    parser.add_argument("--pin", default=None, help="Parent PIN, needed when this PC already has one")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    if args and args[0] == "enroll":
        ns = _build_enroll_parser().parse_args(args[1:])
        return run_enroll_cli(code=ns.code, server_url=ns.server, db_path=ns.db, device_name=ns.name,
                              parent_pin=ns.pin)

    if args and args[0] == "run":
        # Standalone runner for testing or dev mode
        if not acquire_agent_single_instance():
            logger.info("An Echo Kiddo agent is already running on this PC; exiting.")
            return 0
        core = OGKServiceCore()
        _install_console_close_handler(core)
        core.start()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            core.stop()
    elif _IS_WINDOWS and "win32serviceutil" in sys.modules:
        win32serviceutil.HandleCommandLine(OGKWindowsService)
        if args and args[0] == "install":
            configure_scm_recovery("OGKService")
    else:
        print("Usage: python win_service.py run | enroll --code <PAIRING_CODE> [--server URL]")
    return 0


if __name__ == "__main__":
    sys.exit(main())

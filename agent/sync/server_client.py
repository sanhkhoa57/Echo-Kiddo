"""Server Sync Client for OGK-Agent (FR-LC-01, FR-LC-02, FR-LC-03, FR-LC-04, Section 5).
Manages Enrollment, 60s Heartbeat, Event Batch Upload, Policy Sync, and WebSocket Urgent Command Hub.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import socket
import time
from collections import deque
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Callable
import httpx
import websockets

from agent.core.policy_verifier import (
    verify_policy,
    decode_policy,
    default_policy_secret,
    is_server_format,
)

logger = logging.getLogger("OGK.ServerClient")

SYNC_INTERVAL_SEC = 60.0     # heartbeat + event batch while the server answers
SYNC_RETRY_BASE_SEC = 3.0    # first retry after a failed heartbeat; doubles up to 60s


class CertificatePinError(RuntimeError):
    """The server presented a certificate other than the pinned one."""


class AgentServerClient:
    """Manages all communications between OGK-Agent and OGK-Server."""

    def __init__(
        self,
        server_url: str,
        device_id: str = "",
        child_id: str = "",
        access_token: str = "",
        refresh_token: str = "",
        device_secret: Optional[str] = None,
        pinned_cert_fingerprint: Optional[str] = None,
        event_buffer=None,
        screen_time_mgr=None,
        app_controller=None,
        domain_engine=None,
        db=None,
        http_client: Optional[httpx.AsyncClient] = None,
        on_lock_now_callback: Optional[Callable[[], None]] = None,
        on_revoked_callback: Optional[Callable[[], None]] = None,
    ):
        self.server_url = server_url.rstrip("/")
        self.device_id = device_id
        self.child_id = child_id
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.device_secret = device_secret
        # SHA-256 of the server certificate (DER), as printed by scripts/setup_lab.py
        self.pinned_cert_fingerprint = pinned_cert_fingerprint or os.getenv("OGK_PINNED_CERT_FINGERPRINT") or None

        self.event_buffer = event_buffer
        self.screen_time_mgr = screen_time_mgr
        self.app_controller = app_controller
        self.domain_engine = domain_engine
        self.db = db
        self.on_lock_now_callback = on_lock_now_callback
        self.on_revoked_callback = on_revoked_callback
        # The parent unpaired this device: nothing may be enforced until it is paired again
        self.revoked: bool = False

        self._http_client = http_client
        self.current_policy_version: int = 1
        self.active_policy: Dict[str, Any] = {}
        self.ws_connected: bool = False
        # Last heartbeat reached the server (shown by the installer as "connected")
        self.last_heartbeat_ok: bool = False
        self.last_heartbeat_at: float = 0.0  # wall clock of the last heartbeat that reached the server
        self._running: bool = False
        self._tasks: set = set()
        # Command ids already executed (pending commands are re-delivered by heartbeat)
        self._executed_command_ids: deque = deque(self._load_executed_command_ids(), maxlen=512)
        self._pending_http_acks: set[str] = set()
        self._client_lock: Optional[asyncio.Lock] = None
        self._refresh_lock: Optional[asyncio.Lock] = None
        self._sync_now_event: Optional[asyncio.Event] = None
        self._sync_loop: Optional[asyncio.AbstractEventLoop] = None
        self._server_rejects_live_state: bool = False
        # Set while the tray is not visible: no data leaves this PC invisibly (F5)
        self.upload_paused: bool = False

        # Pairing identity survives restarts: fill anything not passed in from agent.db
        self.load_saved_credentials()
        self._sync_identity()

    def _load_executed_command_ids(self) -> list:
        try:
            return list(self.db.get_executed_command_ids()) if self.db else []
        except Exception as e:
            logger.debug("Could not read executed commands: %s", e)
            return []

    def reset_connections(self) -> None:
        """Forgets everything tied to an event loop that died, before running on a new one."""
        self._http_client = None
        self._client_lock = None
        self._refresh_lock = None
        self._sync_now_event = None
        self._sync_loop = None
        self._tasks.clear()
        self.ws_connected = False

    # ------------------------------------------------------------------ credentials
    def policy_secret(self) -> str:
        """Key for verifying policy / command HMACs: issued at enrollment, else env / lab default."""
        return self.device_secret or default_policy_secret()

    def _sync_identity(self) -> None:
        """Propagates device_id / child_id to the event buffer so events can be recorded."""
        if self.event_buffer is not None and self.device_id and self.child_id:
            try:
                self.event_buffer.device_id = self.device_id
                self.event_buffer.child_id = self.child_id
            except Exception:
                pass

    def load_saved_credentials(self) -> bool:
        """Fills device_id / child_id / tokens / policy secret that were not passed to the
        constructor from agent.db. Returns True when a paired identity is available."""
        if not self.db or not hasattr(self.db, "get_device_credentials"):
            return bool(self.device_id and self.access_token)
        try:
            creds = self.db.get_device_credentials()
        except Exception as e:
            logger.debug("Could not read device credentials: %s", e)
            creds = None
        if isinstance(creds, dict):
            saved_url = (creds.get("server_url") or "").rstrip("/")
            if not self.device_id and saved_url and saved_url != self.server_url:
                # Re-paired to a different server while running: switch URL and reset pin
                self.server_url = saved_url
                self.pinned_cert_fingerprint = creds.get("pinned_cert_fingerprint") or None
            elif self.server_url == saved_url:
                self.pinned_cert_fingerprint = self.pinned_cert_fingerprint or creds.get("pinned_cert_fingerprint")
            self.device_id = self.device_id or creds.get("device_id") or ""
            self.child_id = self.child_id or creds.get("child_id") or ""
            self.access_token = self.access_token or creds.get("access_token") or ""
            self.refresh_token = self.refresh_token or creds.get("refresh_token") or ""
            self.device_secret = self.device_secret or creds.get("policy_hmac_secret") or None
            self.revoked = bool(creds.get("revoked_at_utc")) and not self.device_id
        self._sync_identity()
        return bool(self.device_id and self.access_token)

    def handle_revocation(self) -> None:
        """Server answered 403: the parent removed this device on the dashboard. Forget the
        pairing and the cached policy, then let the service release every restriction."""
        if self.revoked:
            return
        logger.warning("This device was unpaired on the parent dashboard: releasing all enforcement.")
        self.revoked = True
        self.device_id = self.child_id = self.access_token = self.refresh_token = ""
        self.device_secret = None
        self.active_policy = {}
        if self.domain_engine is not None:
            try:
                self.domain_engine.load_policy([])
            except Exception as e:
                logger.debug("Could not clear domain rules: %s", e)
        if self.db is not None and hasattr(self.db, "mark_device_revoked"):
            try:
                self.db.mark_device_revoked()
            except Exception as e:
                logger.error("Could not record the unpairing in agent.db: %s", e)
        if self.on_revoked_callback:
            try:
                self.on_revoked_callback()
            except Exception as e:
                logger.error("on_revoked_callback error: %s", e)

    def _check_revoked(self, resp) -> bool:
        """Device endpoints return 403 only for a device the parent revoked."""
        if getattr(resp, "status_code", None) == 403:
            self.handle_revocation()
            return True
        return False

    def _persist_credentials(self, *, required: bool = False, **extra: Any) -> None:
        """Saves the current pairing identity to agent.db."""
        if not self.db or not hasattr(self.db, "save_device_credentials"):
            return
        try:
            self.db.save_device_credentials(
                device_id=self.device_id,
                child_id=self.child_id,
                access_token=self.access_token,
                refresh_token=self.refresh_token,
                server_url=self.server_url,
                **extra,
            )
        except Exception as e:
            if required:
                raise RuntimeError("Server đã ghép đôi nhưng máy này không lưu được thông tin thiết bị. "
                                   "Kiểm tra quyền ghi agent.db rồi tạo mã mới để thử lại.") from e
            logger.error("Could not persist device credentials: %s", e)

    def verify_cert_fingerprint(self, cert_der: bytes) -> bool:
        """Verifies server certificate SHA-256 fingerprint against pinned value."""
        if not self.pinned_cert_fingerprint:
            return True
        import hashlib
        computed = hashlib.sha256(cert_der).hexdigest().lower()
        expected = self.pinned_cert_fingerprint.lower().replace(":", "").replace(" ", "")
        return computed == expected

    def _fetch_peer_cert_der(self, host: str, port: int) -> bytes:
        """Opens a TLS connection and returns the server's leaf certificate (DER).
        Chain validation is not needed here: the pin itself is the trust decision."""
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=5.0) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return tls.getpeercert(binary_form=True) or b""

    async def enforce_certificate_pin(self) -> Optional[bytes]:
        """Certificate Pinning (F5): refuses to talk to an HTTPS/WSS server whose certificate
        does not match the pinned SHA-256 fingerprint. No-op for http:// or when no pin is set."""
        if not self.pinned_cert_fingerprint:
            return None
        from urllib.parse import urlsplit
        parts = urlsplit(self.server_url)
        if parts.scheme not in ("https", "wss"):
            return None
        der = await asyncio.get_running_loop().run_in_executor(
            None, self._fetch_peer_cert_der, parts.hostname, parts.port or 443
        )
        if not der or not self.verify_cert_fingerprint(der):
            raise CertificatePinError(
                f"Server certificate for {parts.hostname} does not match the pinned fingerprint."
            )
        return der

    def _pinned_ssl_context(self, der: bytes):
        """TLS context that trusts exactly the pinned certificate and nothing else, so the
        connection that carries data is held to the same certificate the pin check saw."""
        import ssl
        return ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(der))

    def _ca_bundle(self) -> Optional[str]:
        """OGK_CA_CERT if it exists, else certs/server.crt in the project (lab CA)."""
        from pathlib import Path
        for candidate in (os.getenv("OGK_CA_CERT"), "certs/server.crt",
                          str(Path(__file__).resolve().parents[2] / "certs" / "server.crt")):
            if candidate and os.path.exists(candidate):
                return candidate
        return None

    def _build_ssl_context(self, pinned_der: Optional[bytes] = None):
        """Builds an SSLContext trusting the pinned cert, or system CAs + optional lab cert.

        Loading certs/server.crt ON TOP OF system default CAs ensures both self-signed lab
        servers AND public HTTPS tunnels (e.g. Cloudflare Tunnel) verify cleanly.
        """
        import ssl
        if pinned_der:
            return self._pinned_ssl_context(pinned_der)
        explicit_ca = os.getenv("OGK_CA_CERT")
        if explicit_ca and os.path.exists(explicit_ca):
            ctx = ssl.create_default_context()
            ctx.load_verify_locations(cafile=explicit_ca)
            return ctx
        local_ca = self._ca_bundle()
        if local_ca:
            ctx = ssl.create_default_context()
            try:
                ctx.load_verify_locations(cafile=local_ca)
            except Exception as e:
                logger.debug("Ignoring unreadable local CA %s: %s", local_ca, e)
            return ctx
        if os.getenv("OGK_INSECURE_TLS") == "1":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        return None

    async def get_http_client(self) -> httpx.AsyncClient:
        """Returns shared or new async httpx client supporting custom CA/cert pinning."""
        if self._http_client is not None and not self._http_client.is_closed:
            return self._http_client
        if self._client_lock is None:
            self._client_lock = asyncio.Lock()
        async with self._client_lock:
            if self._http_client is not None and not self._http_client.is_closed:
                return self._http_client
            # A new connection pool is only created after the pinned certificate is confirmed
            pinned_der = await self.enforce_certificate_pin()
            ssl_ctx = self._build_ssl_context(pinned_der=pinned_der)
            verify: Any = ssl_ctx if ssl_ctx is not None else True
            self._http_client = httpx.AsyncClient(timeout=10.0, verify=verify)
            return self._http_client

    async def enroll(
        self,
        pairing_code: str,
        device_fingerprint: str,
        windows_user_sid: Optional[str] = None,
        device_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes device enrollment using pairing code (FR-LC-01).
        Stores credentials and signed initial policy.
        """
        client = await self.get_http_client()
        url = f"{self.server_url}/api/v1/enroll"
        # Must match server DeviceEnrollRequest exactly (extra fields are forbidden)
        payload: Dict[str, Any] = {
            "pairing_code": pairing_code,
            "device_name": (device_name or socket.gethostname() or "OGK-Device")[:100],
            "device_fingerprint": device_fingerprint,
        }
        if windows_user_sid:
            payload["windows_user_sid"] = windows_user_sid

        resp = await client.post(url, json=payload)
        if resp.status_code != 200:
            try:
                body = resp.json()
            except ValueError:
                body = None
            detail = body.get("detail") if isinstance(body, dict) else None
            message = detail[:250] if isinstance(detail, str) else "Kiểm tra địa chỉ Server trên Dashboard."
            raise RuntimeError(f"Server trả về HTTP {resp.status_code}. {message}")

        data = resp.json()
        self.device_id = data["device_id"]
        self.child_id = data["child_id"]
        self.access_token = data["access_token"]
        self.refresh_token = data["refresh_token"]
        if data.get("policy_hmac_secret"):
            self.device_secret = data["policy_hmac_secret"]
        self.revoked = False

        self._sync_identity()
        self._persist_credentials(
            required=True,
            pinned_cert_fingerprint=self.pinned_cert_fingerprint or "",
            offline_pin_hash=data.get("offline_pin_hash"),
            policy_hmac_secret=self.device_secret,
        )

        # Process initial signed policy
        policy = data.get("policy", {})
        if policy and not self._apply_policy(policy):
            logger.error("Enrollment succeeded but the initial policy failed verification.")

        logger.info("Device successfully enrolled! Device ID: %s, Child ID: %s", self.device_id, self.child_id)
        return data

    async def refresh_access_token(self) -> bool:
        """Refreshes expired access_token using refresh_token (serialized to prevent races)."""
        if not self.refresh_token:
            return False
        if self._refresh_lock is None:
            self._refresh_lock = asyncio.Lock()

        token_before = self.access_token
        async with self._refresh_lock:
            if self.access_token and self.access_token != token_before:
                return True  # Another task already refreshed the token
            client = await self.get_http_client()
            url = f"{self.server_url}/api/v1/auth/device/refresh"
            try:
                # Server DeviceRefreshRequest accepts only `refresh_token`
                resp = await client.post(url, json={"refresh_token": self.refresh_token})
                if resp.status_code == 200:
                    data = resp.json()
                    self.access_token = data["access_token"]
                    self._persist_credentials()
                    logger.debug("Access token refreshed successfully.")
                    return True
                elif self._check_revoked(resp):
                    return False
                else:
                    logger.warning("Token refresh rejected: %s", resp.text)
                    return False
            except Exception as e:
                logger.error("Token refresh network error: %s", e)
                return False

    @staticmethod
    def _drop_live_state(payload: Dict[str, Any]) -> None:
        for name in ("bonus_sec", "parent_paused", "parent_pause_remaining_sec"):
            payload.pop(name, None)

    async def send_heartbeat(self) -> Dict[str, Any]:
        """
        Sends 60s heartbeat to server (FR-LC-02).
        Computes clock drift and processes pending commands.
        """
        client = await self.get_http_client()
        url = f"{self.server_url}/api/v1/heartbeat"

        used_sec = self.screen_time_mgr.used_total_sec if self.screen_time_mgr else 0
        mono_sec = self.screen_time_mgr.last_monotonic if self.screen_time_mgr else 0.0
        bonus_sec = getattr(self.screen_time_mgr, "bonus_sec", 0) if self.screen_time_mgr else 0
        parent_paused = bool(self.screen_time_mgr.is_parent_paused()) if self.screen_time_mgr else False
        pause_rem = (
            self.screen_time_mgr.get_parent_pause_remaining_seconds()
            if (self.screen_time_mgr and hasattr(self.screen_time_mgr, "get_parent_pause_remaining_seconds"))
            else 0
        )

        # Must match server HeartbeatRequest exactly (extra="forbid"); the device identity
        # comes from the Bearer token, not from the body.
        acked_to_send = list(self._pending_http_acks)
        payload: Dict[str, Any] = {
            "used_sec": max(0, int(used_sec)),
            "bonus_sec": max(0, int(bonus_sec)),
            "parent_paused": parent_paused,
            "parent_pause_remaining_sec": max(0, int(pause_rem)),
            "local_utc": datetime.now(timezone.utc).isoformat(),
            "monotonic_sec": max(0.0, float(mono_sec)),
            "policy_version": max(0, int(self.current_policy_version)),
        }
        if acked_to_send:
            payload["acked_command_ids"] = acked_to_send[:200]
        if self._server_rejects_live_state:
            self._drop_live_state(payload)
        headers = {"Authorization": f"Bearer {self.access_token}"}

        resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code == 401:
            # Token expired, try refreshing
            if await self.refresh_access_token():
                headers = {"Authorization": f"Bearer {self.access_token}"}
                resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code == 422 and not self._server_rejects_live_state:
            # A server older than this agent refuses fields it does not know
            self._drop_live_state(payload)
            resp = await client.post(url, json=payload, headers=headers)
            self._server_rejects_live_state = resp.status_code == 200

        if self.revoked or self._check_revoked(resp):
            return {}
        if resp.status_code != 200:
            raise RuntimeError(f"Heartbeat failed ({resp.status_code}): {resp.text}")

        # Server accepted our heartbeat, so these ACKs have been delivered
        if acked_to_send:
            self._pending_http_acks.difference_update(acked_to_send)

        data = resp.json()
        server_utc = data.get("server_utc")
        if server_utc and self.screen_time_mgr:
            self.screen_time_mgr.verify_clock_drift(server_utc)

        # Check policy version mismatch
        latest_ver = data.get("latest_policy_version", self.current_policy_version)
        if latest_ver > self.current_policy_version:
            logger.info("Newer policy version detected (%d > %d). Syncing policy.", latest_ver, self.current_policy_version)
            await self.fetch_and_apply_policy()

        # Execute any pending commands and queue HTTP ACKs for the next heartbeat
        pending_cmds = data.get("pending_commands", [])
        for cmd in pending_cmds:
            await self.handle_command_envelope(cmd)
            cid = cmd.get("command_id") if isinstance(cmd, dict) else None
            if cid and self.verify_command_signature(cmd):
                self._pending_http_acks.add(cid)

        return data

    async def upload_event_batch(self) -> int:
        """
        Uploads pending events from event_buffer to server (FR-LC-04, FR-F3-01).
        Uses idempotency_key to prevent duplicate ingestion.
        Returns count of successfully synced events.
        """
        if not self.event_buffer or self.upload_paused:
            return 0
        try:
            self.event_buffer.db.prune_expired_events()
        except Exception as e:
            logger.debug("Event retention sweep failed: %s", e)

        batch = self.event_buffer.get_pending_batch(limit=200)
        if not batch:
            return 0

        client = await self.get_http_client()
        url = f"{self.server_url}/api/v1/events/batch"
        headers = {"Authorization": f"Bearer {self.access_token}"}

        # Filter fields strictly
        clean_events = []
        for item in batch:
            clean_events.append({
                "idempotency_key": item["idempotency_key"],
                "ts": item["ts"],
                "device_id": item["device_id"],
                "child_id": item["child_id"],
                "type": item["type"],
                "subject": item["subject"],
                "duration_sec": item.get("duration_sec", 0),
                "policy_id": item.get("policy_id", "default_policy"),
            })

        resp = await client.post(url, json={"events": clean_events}, headers=headers)
        if resp.status_code == 401:
            if await self.refresh_access_token():
                headers = {"Authorization": f"Bearer {self.access_token}"}
                resp = await client.post(url, json={"events": clean_events}, headers=headers)

        if self.revoked or self._check_revoked(resp):
            return 0
        if resp.status_code == 200:
            # Mark uploaded events as synced
            keys = [e["idempotency_key"] for e in clean_events]
            self.event_buffer.mark_synced(keys)
            logger.info("Successfully synced %d events to server.", len(keys))
            return len(keys)
        else:
            logger.warning("Event batch upload failed (%d): %s", resp.status_code, resp.text)
            return 0

    async def fetch_and_apply_policy(self) -> bool:
        """Fetches signed policy from GET /api/v1/policy and verifies HMAC signature."""
        client = await self.get_http_client()
        url = f"{self.server_url}/api/v1/policy"
        headers = {"Authorization": f"Bearer {self.access_token}"}

        resp = await client.get(url, headers=headers)
        if resp.status_code == 401:
            if await self.refresh_access_token():
                headers = {"Authorization": f"Bearer {self.access_token}"}
                resp = await client.get(url, headers=headers)

        if self.revoked or self._check_revoked(resp):
            return False
        if resp.status_code != 200:
            logger.error("Failed to fetch policy (%d): %s", resp.status_code, resp.text)
            return False

        policy = resp.json()
        applied = self._apply_policy(policy)
        # Unsigned metadata: refresh the parent-PIN hash only alongside a verified policy
        if applied and isinstance(policy, dict) and policy.get("offline_pin_hash") and self.device_id:
            self._persist_credentials(offline_pin_hash=policy["offline_pin_hash"])
        return applied

    def _apply_policy(self, policy: Dict[str, Any]) -> bool:
        """Verifies policy signature and applies rules to runtime engines."""
        # 1. Verify signature
        is_valid, reason = verify_policy(policy, self.policy_secret())
        if not is_valid:
            logger.error("Policy rejected! Reason: %s", reason)
            return False

        # The signing key is shared by all devices of a server: bind the policy to this child
        if is_server_format(policy) and self.child_id and policy.get("child_id") != self.child_id:
            logger.error("Policy rejected! Reason: issued for a different child profile")
            return False

        # Reject policy version downgrade for the same active child profile
        incoming_ver = policy.get("version")
        if (
            self.active_policy
            and isinstance(incoming_ver, int)
            and incoming_ver < self.current_policy_version
            and (not is_server_format(policy) or policy.get("child_id") == self.active_policy.get("child_id"))
        ):
            logger.warning(
                "Policy downgrade rejected! Incoming v%d < active v%d",
                incoming_ver, self.current_policy_version,
            )
            return False

        # Runtime copy with decoded helper keys (app_rules, domain_rules, category_quotas,
        # category_budgets, schedule_matrix, ...) derived from the signed fields only
        self.active_policy = decode_policy(policy)
        self.current_policy_version = policy.get("version", self.current_policy_version)

        # 2. Persist the original signed payload in local DB cache (re-verified on restart)
        if self.db:
            sig = policy.get("signature", "")
            policy_json_str = json.dumps(policy)
            self.db.save_cached_policy(self.current_policy_version, policy_json_str, sig)

        # 3. Apply domain rules to DomainPolicyEngine
        if self.domain_engine:
            self.domain_engine.load_policy(self.active_policy.get("domain_rules") or [])

        logger.info("Successfully applied policy v%d", self.current_policy_version)
        return True

    def verify_command_signature(self, cmd_envelope: Dict[str, Any]) -> bool:
        """Verifies the HMAC-SHA256 of an urgent command (same formula as server CommandHub)."""
        if not isinstance(cmd_envelope, dict):
            return False
        signature = cmd_envelope.get("signature")
        cmd_id = cmd_envelope.get("command_id")
        command = cmd_envelope.get("command")
        issued_at = cmd_envelope.get("issued_at_utc")
        params = cmd_envelope.get("params") or {}
        if not all(isinstance(v, str) and v for v in (signature, cmd_id, command, issued_at)):
            return False
        data = f"{cmd_id}:{command}:{issued_at}:{json.dumps(params, sort_keys=True)}"
        expected = hmac.new(self.policy_secret().encode("utf-8"), data.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)

    async def handle_command_envelope(self, cmd_envelope: Dict[str, Any]) -> bool:
        """Entry point for commands received from the network (WebSocket / heartbeat).
        Executes only correctly signed commands, and each command_id at most once."""
        if not self.verify_command_signature(cmd_envelope):
            logger.warning("Rejected urgent command with missing or invalid signature.")
            return False
        cmd_id = cmd_envelope["command_id"]
        if cmd_id in self._executed_command_ids:
            return False
        self._executed_command_ids.append(cmd_id)
        await self._execute_command(cmd_envelope)
        if self.db and cmd_envelope["command"] == "ADD_TIME_15M":
            # Saved across restarts, or a re-delivered +15 minutes would be granted again. Other
            # commands are safe to repeat, and a pause (kept in memory only) has to be.
            try:
                self.db.mark_command_executed(cmd_id)
            except Exception as e:
                logger.warning("Could not save executed command %s: %s", cmd_id, e)
        return True

    async def _execute_command(self, cmd_envelope: Dict[str, Any]) -> None:
        """Executes an urgent command envelope (FR-LC-03, Section 5.2)."""
        cmd_type = cmd_envelope.get("command")
        params = cmd_envelope.get("params", {})
        cmd_id = cmd_envelope.get("command_id", "")
        logger.info("Executing urgent command: %s (ID: %s)", cmd_type, cmd_id)

        if cmd_type == "LOCK_NOW":
            if self.screen_time_mgr:
                # Cancel any previous parent-pause/unlock override so LOCK_NOW takes effect immediately
                if hasattr(self.screen_time_mgr, "cancel_parent_pause"):
                    self.screen_time_mgr.cancel_parent_pause()
                self.screen_time_mgr.set_manual_lock(True)
            if self.app_controller:
                # Offload blocking process scan & 1s wait_procs off the DNS asyncio event loop
                loop = asyncio.get_running_loop()
                await loop.run_in_executor(
                    None,
                    lambda: self.app_controller.scan_and_enforce(
                        app_rules=self.active_policy.get("app_rules", []),
                        is_locked=True,
                        policy_id=str(self.current_policy_version),
                    ),
                )
            if self.on_lock_now_callback:
                try:
                    self.on_lock_now_callback()
                except Exception as cb_err:
                    logger.debug("on_lock_now_callback error: %s", cb_err)

        elif cmd_type == "UNLOCK":
            if self.screen_time_mgr:
                self.screen_time_mgr.set_manual_lock(False)
                # If the schedule or daily quota would still immediately re-lock the PC,
                # open a temporary override window so the parent's UNLOCK button actually works.
                still_locked, lock_reason, _ = self.screen_time_mgr.evaluate_lock_status(self.active_policy)
                if lock_reason == "OUTSIDE_ALLOWED_SCHEDULE":
                    duration_sec = int(params.get("duration_seconds", 1800))
                    self.screen_time_mgr.activate_parent_pause(duration_sec)
                elif (still_locked and lock_reason == "DAILY_LIMIT_REACHED") or lock_reason == "GRACE_PERIOD":
                    bonus_sec = int(params.get("bonus_seconds", 900))
                    remaining = self.screen_time_mgr.get_remaining_seconds(self.active_policy)
                    grant = bonus_sec + max(0, -remaining)
                    self.screen_time_mgr.add_bonus_time(grant)
                    self.screen_time_mgr.grace_period_start_monotonic = None

        elif cmd_type == "ADD_TIME_15M":
            bonus_sec = params.get("bonus_seconds", 900)
            if self.screen_time_mgr:
                self.screen_time_mgr.grant_extra_time(self.active_policy, bonus_sec)

        elif cmd_type == "PARENT_PAUSE_2H":
            duration = params.get("duration_seconds", 7200)
            if self.screen_time_mgr:
                self.screen_time_mgr.activate_parent_pause(duration, all_controls=True)

        elif cmd_type == "PURGE_DATA":
            if self.event_buffer:
                self.event_buffer.purge_local_events()
            if self.screen_time_mgr:
                self.screen_time_mgr.used_total_sec = 0
                self.screen_time_mgr.category_used_sec = {}
                self.screen_time_mgr._persist_state_to_db()

        elif cmd_type == "POLICY_UPDATED":
            await self.fetch_and_apply_policy()

        if cmd_type in ("LOCK_NOW", "UNLOCK", "ADD_TIME_15M", "PARENT_PAUSE_2H", "PURGE_DATA"):
            self.trigger_immediate_sync()

    def trigger_immediate_sync(self) -> None:
        """Wakes _sync_worker_loop so Dashboard sees updated bonus/pause/usage and the child's
        requests without waiting 60s. Safe to call from any thread (the tray's IPC thread does)."""
        loop, event = self._sync_loop, self._sync_now_event
        if loop is None or event is None:
            return  # not running yet: the first sync goes out as soon as it starts
        try:
            loop.call_soon_threadsafe(event.set)
        except RuntimeError as e:  # the loop was just closed (service stopping / restarting)
            logger.debug("Could not wake the sync loop: %s", e)

    async def run_websocket_loop(self) -> None:
        """Maintains persistent WebSocket connection for real-time urgent commands (< 5s) with Exponential Backoff + Jitter."""
        retry_count = 0
        base_delay = 1.0
        max_delay = 60.0
        refreshed = False  # one token refresh + quick retry per failure, then back off

        while self._running:
            if not self.device_id or not self.access_token:
                if self.load_saved_credentials() and self.db:
                    # Paired again by the installer / `enroll` CLI: pick up its signed policy
                    cached = self.db.get_cached_policy()
                    if cached and cached.get("policy"):
                        self._apply_policy(cached["policy"])
            if not self.device_id or not self.access_token:
                await asyncio.sleep(2.0)
                continue

            ws_url = self.server_url.replace("http://", "ws://").replace("https://", "wss://")
            endpoint = f"{ws_url}/ws/agent/{self.device_id}"
            try:
                headers = {"Authorization": f"Bearer {self.access_token}"}
                ssl_context = None
                if endpoint.startswith("wss://"):
                    pinned_der = await self.enforce_certificate_pin()
                    # A public tunnel uses the library's normal verified TLS context.
                    # Explicit ssl=None is rejected for wss:// by websockets.
                    ssl_context = self._build_ssl_context(pinned_der=pinned_der) or True
                async with websockets.connect(endpoint, additional_headers=headers, ssl=ssl_context) as ws:
                    self.ws_connected = True
                    retry_count = 0  # Reset backoff upon successful connection
                    refreshed = False
                    logger.info("Connected to WebSocket Command Hub: %s", endpoint)

                    async for msg_str in ws:
                        try:
                            msg = json.loads(msg_str)
                            if msg.get("msg_type") == "URGENT_COMMAND":
                                if not self.verify_command_signature(msg):
                                    logger.warning("Rejected unsigned / forged urgent command.")
                                    continue
                                # Duplicates are not re-executed but still ACKed so the
                                # server can drop them from its pending queue
                                await self.handle_command_envelope(msg)
                                ack = {
                                    "msg_type": "COMMAND_ACK",
                                    "command_id": msg.get("command_id"),
                                    "status": "EXECUTED",
                                    "executed_at_utc": datetime.now(timezone.utc).isoformat(),
                                }
                                await ws.send(json.dumps(ack))
                        except Exception as parse_err:
                            logger.error("Error processing WebSocket message: %s", parse_err)
                # Closed cleanly by the server: no exception, but do not reconnect in a tight loop
                self.ws_connected = False
                await asyncio.sleep(1.0)

            except Exception as e:
                self.ws_connected = False
                # Device access tokens expire every 15m: refresh immediately before reconnecting
                if self.refresh_token and not refreshed:
                    try:
                        if await self.refresh_access_token():
                            refreshed = True
                            await asyncio.sleep(0.5)
                            continue
                    except Exception:
                        pass
                retry_count += 1
                import random
                # Exponential backoff: min(60, base * 2^retries) + random jitter [0.1, 1.0]
                delay = min(max_delay, base_delay * (2 ** min(retry_count, 6)))
                jitter = random.uniform(0.1, 1.0)
                total_sleep = delay + jitter
                logger.warning(
                    "WebSocket connection lost (%s): %s. Reconnecting in %.2fs (attempt %d)...",
                    endpoint, e, total_sleep, retry_count
                )
                await asyncio.sleep(total_sleep)
                refreshed = False

    async def start(self) -> None:
        """Starts background loops for heartbeat, event sync, and WebSocket."""
        self._running = True
        # Pairing identity persisted by a previous enroll() / token refresh
        self.load_saved_credentials()
        # Try loading cached policy from SQLite
        if self.db:
            cached = self.db.get_cached_policy()
            if cached and cached.get("policy"):
                self._apply_policy(cached["policy"])

        # Start WebSocket task and Heartbeat & Event Sync loop (keep strong task references)
        for coro in (self.run_websocket_loop(), self._sync_worker_loop()):
            task = asyncio.create_task(coro)
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _sync_worker_loop(self) -> None:
        """Background loop running heartbeat and event sync every 60s.

        The first heartbeat goes out as soon as the device has credentials (also when the
        installer pairs it after the agent started), and a failed one is retried after
        3, 6, 12 ... s instead of a flat minute, so the dashboard shows the device online
        within seconds of installation."""
        self._sync_now_event = asyncio.Event()
        self._sync_loop = asyncio.get_running_loop()
        failures = 0
        while self._running:
            if not self.device_id or not self.access_token:
                self.load_saved_credentials()
            if not self.device_id or not self.access_token or self.revoked:
                await asyncio.sleep(2.0)
                continue
            try:
                await self.send_heartbeat()
                self.last_heartbeat_ok = True
                self.last_heartbeat_at = time.time()
                failures = 0
            except Exception as e:
                self.last_heartbeat_ok = False
                failures += 1
                logger.debug("Heartbeat failed (attempt %d): %s", failures, e)
            if failures == 0:
                # A rejected event batch must not slow the heartbeat down
                try:
                    await self.upload_event_batch()
                except Exception as e:
                    logger.debug("Event batch upload failed: %s", e)
            delay = SYNC_INTERVAL_SEC if failures == 0 else min(
                SYNC_INTERVAL_SEC, SYNC_RETRY_BASE_SEC * (2 ** min(failures - 1, 10)))
            await self._wait_next_sync(delay)

    async def _wait_next_sync(self, delay: float) -> None:
        """Sleeps until the next sync, or until trigger_immediate_sync()."""
        try:
            await asyncio.wait_for(self._sync_now_event.wait(), timeout=delay)
        except asyncio.TimeoutError:
            pass
        self._sync_now_event.clear()

    def stop(self) -> None:
        """Stops client tasks."""
        self._running = False

"""Event Pydantic v2 Schema - STRICT 7-field enforcement (Section F3 & BR-07)."""
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated
import tldextract
from pydantic import BaseModel, ConfigDict, Field, field_validator

_ISO_TS_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
    r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)

# Any name Windows allows for a file ("notepad++.exe", "setup (1).exe"): one refused event makes
# the whole batch fail with 422, and the agent then resends that batch forever.
_APP_NAME_RE = re.compile(r'[^<>:"|*\x00-\x1f\x7f]+')


def format_utc_ts(dt: datetime) -> str:
    """Format a timezone-aware datetime as canonical fixed-width UTC ISO-8601 (27 chars)."""
    utc = dt.astimezone(timezone.utc)
    return utc.isoformat(timespec="microseconds").replace("+00:00", "Z")


def normalize_iso_utc_timestamp(value: str) -> str:
    """Validate an ISO-8601 timestamp with explicit timezone and normalize to UTC."""
    if not isinstance(value, str) or not _ISO_TS_RE.fullmatch(value):
        raise ValueError(
            "ts must be a valid ISO-8601 timestamp with timezone (e.g. 2026-11-10T15:30:00Z)."
        )
    iso_candidate = value[:10] + "T" + value[11:]
    if iso_candidate[-1] in ("Z", "z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"
    try:
        return format_utc_ts(datetime.fromisoformat(iso_candidate))
    except (ValueError, OverflowError) as exc:
        raise ValueError("ts is not a valid calendar timestamp.") from exc


class EventType(str, Enum):
    APP_START = "app_start"
    APP_STOP = "app_stop"
    DOMAIN_QUERY = "domain_query"
    BLOCKED_APP = "blocked_app"
    BLOCKED_DOMAIN = "blocked_domain"
    QUOTA_WARNING = "quota_warning"
    LOCKED = "locked"
    UNLOCK_REQUEST = "unlock_request"
    OVERRIDE_GRANTED = "override_granted"


# Pre-configured tldextract instance using offline extraction
_extract = tldextract.TLDExtract(suffix_list_urls=None)


def extract_etld_plus_one(domain: str) -> str:
    """Extract registered domain (eTLD+1) for domain subjects."""
    domain_clean = domain.strip().lower().rstrip(".")
    ext = _extract(domain_clean)
    top_domain = getattr(ext, "top_domain_under_public_suffix", None) or getattr(ext, "registered_domain", None)
    if top_domain:
        return top_domain
    # Fallback for domains like localhost or intranet.test
    parts = domain_clean.split(".")
    if len(parts) >= 2:
        return f"{parts[-2]}.{parts[-1]}"
    return domain_clean


class EventCreate(BaseModel):
    """Event ingestion schema.
    
    STRICTLY ENFORCES 7 BUSINESS FIELDS + idempotency_key:
    1. ts
    2. device_id
    3. child_id
    4. type
    5. subject
    6. duration_sec
    7. policy_id
    
    Extra fields are strictly forbidden to uphold data minimization (Nghị định 13/2023).
    """
    model_config = ConfigDict(extra="forbid")

    idempotency_key: Annotated[str, Field(min_length=1, max_length=64, description="Unique deduplication key")]
    ts: Annotated[str, Field(min_length=10, max_length=35, description="ISO-8601 UTC timestamp")]
    device_id: Annotated[str, Field(min_length=1, max_length=36)]
    child_id: Annotated[str, Field(min_length=1, max_length=36)]
    type: EventType
    subject: Annotated[str, Field(min_length=1, max_length=255, description="Application filename OR eTLD+1 domain")]
    duration_sec: Annotated[int, Field(ge=0, default=0)]
    policy_id: Annotated[str, Field(min_length=1, max_length=36)]

    @field_validator("ts")
    @classmethod
    def validate_and_normalize_ts(cls, v: str) -> str:
        return normalize_iso_utc_timestamp(v)

    @field_validator("subject")
    @classmethod
    def validate_and_sanitize_subject(cls, v: str, info) -> str:
        # STRICT PRIVACY RULE: Must not contain full URL path, query params, or fragments
        if "/" in v or "\\" in v:
            raise ValueError("Subject must not contain URL path or directory separator ('/' or '\\'). Full URLs are strictly rejected.")
        if "?" in v or "&" in v:
            raise ValueError("Subject must not contain query parameters ('?' or '&'). Full URLs are strictly rejected.")
        if "#" in v:
            raise ValueError("Subject must not contain URL fragments ('#').")

        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Subject cannot be empty.")

        event_type = info.data.get("type")
        if event_type in (EventType.DOMAIN_QUERY, EventType.BLOCKED_DOMAIN):
            # Normalize to eTLD+1 according to BR-07
            cleaned = extract_etld_plus_one(cleaned)
        elif event_type in (EventType.APP_START, EventType.APP_STOP, EventType.BLOCKED_APP):
            # Application name: sanitize and keep base filename
            cleaned = cleaned.lower()
            if not _APP_NAME_RE.fullmatch(cleaned):
                raise ValueError("App subject must be a valid executable name.")

        return cleaned


class EventBatchRequest(BaseModel):
    """Batch event upload payload (max 200 events per batch)."""
    model_config = ConfigDict(extra="forbid")

    events: Annotated[list[EventCreate], Field(min_length=1, max_length=200)]


class EventBatchResponse(BaseModel):
    accepted_count: int
    duplicate_count: int
    acked_keys: list[str]

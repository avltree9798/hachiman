"""Shared primitives: errors, clock, IDs, tokens, validation helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
TOKEN_BODY_RE = re.compile(r"[A-Za-z0-9_-]{43}\Z")  # base64url of 32 bytes, no padding
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z\Z")


class ApiError(Exception):
    """Maps to the consistent error body {error:{code,message,request_id}} (REQ-CLD-014)."""

    def __init__(self, status: int, code: str, message: str, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retry_after = retry_after


def unauthenticated() -> ApiError:
    return ApiError(401, "unauthenticated", "authentication required")


def forbidden() -> ApiError:
    return ApiError(403, "forbidden", "insufficient role")


def not_found() -> ApiError:
    return ApiError(404, "not_found", "resource not found")


def schema_error(message: str) -> ApiError:
    return ApiError(422, "schema_error", message)


def fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not TIME_RE.match(value):
        return None
    base, _, frac = value[:-1].partition(".")
    try:
        dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    if frac:
        dt = dt.replace(microsecond=int((frac + "000000")[:6]))
    return dt


class Clock:
    def now_dt(self) -> datetime:
        return datetime.now(timezone.utc)

    def now(self) -> str:
        return fmt(self.now_dt())


class FixedClock(Clock):
    def __init__(self, start: str) -> None:
        dt = parse_time(start)
        assert dt is not None
        self._now = dt

    def now_dt(self) -> datetime:
        return self._now

    def advance(self, **kw: float) -> None:
        self._now += timedelta(**kw)

    def set(self, value: str) -> None:
        dt = parse_time(value)
        assert dt is not None
        self._now = dt


def new_id() -> str:
    return str(uuid.uuid4())


def is_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.match(value))


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def new_token(prefix: str) -> str:
    """256-bit opaque bearer token (REQ-CLD-012)."""
    return prefix + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def token_well_formed(token: Any, prefix: str) -> bool:
    return isinstance(token, str) and token.startswith(prefix) and bool(TOKEN_BODY_RE.match(token[len(prefix) :]))


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def bounded_str(value: Any, name: str, max_len: int, *, required: bool = True, pattern: re.Pattern[str] | None = None) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value) or len(value) > max_len:
        raise schema_error(f"{name} must be a string of at most {max_len} characters")
    if pattern is not None and not pattern.match(value):
        raise schema_error(f"{name} has an invalid format")
    return value


def bounded_int(value: Any, name: str, lo: int, hi: int) -> int:
    if type(value) is not int or not lo <= value <= hi:
        raise schema_error(f"{name} must be an integer in [{lo}, {hi}]")
    return value

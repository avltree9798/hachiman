"""Framework-agnostic request/response types and strict body/query parsing."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl

from common import ApiError

MAX_BODY_BYTES = 128 * 1024  # application cap (REQ-CLD-014)
LARGE_BODY_BYTES = 320 * 1024  # only routes that opt in (device action results with a process list)
MAX_QUERY_PARAMS = 20
SECURITY_HEADERS = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "cross-origin-resource-policy": "same-origin",
}


@dataclass
class Request:
    method: str
    path: str
    query_string: str
    headers: dict[str, str]  # lower-cased names
    body: bytes = b""


@dataclass
class Response:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    stream_key: str | None = None  # entry streams this object from the R2 release bucket instead of `body`
    upload: dict[str, Any] | None = None  # entry stores the request body (or these bytes) in the release bucket


def json_response(status: int, payload: Any, request_id: str, extra: dict[str, str] | None = None) -> Response:
    headers = {**SECURITY_HEADERS, "x-request-id": request_id, **(extra or {})}
    body = b"" if status == 304 else json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    return Response(status, body, headers)


def error_response(err: ApiError, request_id: str) -> Response:
    extra = {"retry-after": str(err.retry_after)} if err.retry_after else None
    return json_response(err.status, {"error": {"code": err.code, "message": err.message, "request_id": request_id}}, request_id, extra)


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def parse_json_body(req: Request, limit: int = MAX_BODY_BYTES) -> Any:
    declared = req.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise ApiError(413, "payload_too_large", f"request body exceeds {limit // 1024} KiB")
    if len(req.body) > limit:
        raise ApiError(413, "payload_too_large", f"request body exceeds {limit // 1024} KiB")
    ctype = req.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise ApiError(415, "unsupported_media_type", "content-type must be application/json")
    try:
        return json.loads(req.body.decode("utf-8"), object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise ApiError(400, "invalid_json", "request body is not valid JSON") from None


def parse_query(qs: str) -> dict[str, str]:
    if len(qs) > 2048:
        raise ApiError(400, "invalid_parameter", "query string too long")
    try:
        pairs = parse_qsl(qs, keep_blank_values=True, strict_parsing=bool(qs), max_num_fields=MAX_QUERY_PARAMS)
    except ValueError:
        raise ApiError(400, "invalid_parameter", "malformed query string") from None
    out: dict[str, str] = {}
    for k, v in pairs:
        if k in out:
            raise ApiError(400, "invalid_parameter", f"repeated parameter {k}")
        out[k] = v
    return out

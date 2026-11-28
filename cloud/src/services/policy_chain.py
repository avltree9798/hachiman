"""Signed update chain: manifests, root-signed epoch transitions, monotonic
activation (UPD-001..005). Mirrored by Swift `HachimanPolicy`; both consume
rules/fixtures/policy/chain.json.

Envelope: {"payload": base64(bytes), "signature": base64(ed25519(bytes)), "key_id": str}.
The signature covers the exact payload bytes, so no canonicalisation is needed
to verify. A record's digest is sha256(payload bytes).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_SEQUENCE = 2**31 - 1
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_BUNDLE_BYTES = 8 * 1024 * 1024
CLOCK_SKEW_SECONDS = 300
MANIFEST_TYPE = "hachiman.manifest.v1"
TRANSITION_TYPE = "hachiman.epoch_transition.v1"
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_SCOPE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")
_SEMVER = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\Z")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


class ChainError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class Signer:
    key_id: str
    private: Ed25519PrivateKey

    @classmethod
    def from_seed(cls, seed: bytes, key_id: str) -> "Signer":
        return cls(key_id, Ed25519PrivateKey.from_private_bytes(seed))

    @property
    def public_b64(self) -> str:
        raw = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    def sign_envelope(self, payload: dict[str, Any]) -> "SignedRecord":
        data = canonical(payload)
        env = {
            "key_id": self.key_id,
            "payload": base64.b64encode(data).decode(),
            "signature": base64.b64encode(self.private.sign(data)).decode(),
        }
        return SignedRecord(canonical(env), hashlib.sha256(data).hexdigest(), payload)


@dataclass(frozen=True)
class SignedRecord:
    envelope: bytes
    digest: str
    payload: dict[str, Any]


def make_manifest(
    signer: Signer,
    *,
    channel: str,
    scope: str,
    epoch: int,
    sequence: int,
    predecessor_digest: str | None,
    issued_at: str,
    expires_at: str,
    min_agent_version: str,
    content: bytes,
) -> SignedRecord:
    return signer.sign_envelope(
        {
            "type": MANIFEST_TYPE,
            "channel": channel,
            "scope": scope,
            "epoch": epoch,
            "sequence": sequence,
            "predecessor_digest": predecessor_digest,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "min_agent_version": min_agent_version,
            "content_digest": hashlib.sha256(content).hexdigest(),
            "content_size": len(content),
            "key_id": signer.key_id,
        }
    )


def make_transition(
    root: Signer,
    *,
    channel: str,
    scope: str,
    previous_epoch: int,
    epoch: int,
    operational: Signer,
    revoked_key_ids: list[str],
    initial_manifest_digest: str,
) -> SignedRecord:
    return root.sign_envelope(
        {
            "type": TRANSITION_TYPE,
            "channel": channel,
            "scope": scope,
            "previous_epoch": previous_epoch,
            "epoch": epoch,
            "key_id": operational.key_id,
            "public_key": operational.public_b64,
            "revoked_key_ids": sorted(set(revoked_key_ids)),
            "initial_manifest_digest": initial_manifest_digest,
        }
    )


@dataclass(frozen=True)
class ChainState:
    """Durable high-water mark per channel/scope (UPD-002)."""

    channel: str
    scope: str
    root_public_keys: dict[str, str]
    epoch: int = 0
    sequence: int = 0
    digest: str | None = None
    key_id: str | None = None
    public_key: str | None = None
    initial_digest: str | None = None
    transition_digest: str | None = None
    revoked: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def initial(cls, *, channel: str, scope: str, root_public_keys: dict[str, str]) -> "ChainState":
        return cls(channel=channel, scope=scope, root_public_keys=dict(root_public_keys))


def _b64(value: Any, name: str) -> bytes:
    if not isinstance(value, str):
        raise ChainError("malformed", f"{name} must be base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ChainError("malformed", f"{name} is not valid base64") from None


def _verify(public_b64: str, data: bytes, sig: bytes) -> None:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64))
        key.verify(sig, data)
    except (InvalidSignature, ValueError):
        raise ChainError("bad_signature") from None


def parse_envelope(envelope: bytes) -> tuple[str, bytes, bytes, dict[str, Any]]:
    if not isinstance(envelope, (bytes, bytearray)) or len(envelope) > MAX_ENVELOPE_BYTES:
        raise ChainError("malformed", "envelope too large or not bytes")
    try:
        env = json.loads(envelope)
    except (ValueError, UnicodeDecodeError):
        raise ChainError("malformed", "envelope is not JSON") from None
    if not isinstance(env, dict) or set(env) != {"key_id", "payload", "signature"}:
        raise ChainError("malformed", "envelope must have key_id, payload, signature")
    key_id = env["key_id"]
    if not isinstance(key_id, str) or not _KEY_ID.match(key_id):
        raise ChainError("malformed", "bad key_id")
    payload_bytes = _b64(env["payload"], "payload")
    sig = _b64(env["signature"], "signature")
    if len(sig) != 64:
        raise ChainError("malformed", "signature must be 64 bytes")
    try:
        payload = json.loads(payload_bytes)
    except (ValueError, UnicodeDecodeError):
        raise ChainError("malformed", "payload is not JSON") from None
    if not isinstance(payload, dict):
        raise ChainError("malformed", "payload must be an object")
    return key_id, payload_bytes, sig, payload


def _is_int(v: Any) -> bool:
    return type(v) is int


def _check_common(p: dict[str, Any], state: ChainState) -> None:
    if p.get("channel") != state.channel:
        raise ChainError("channel_mismatch")
    if p.get("scope") != state.scope:
        raise ChainError("scope_mismatch")


def apply_record(state: ChainState, envelope: bytes) -> ChainState:
    """Verify one history record and return the advanced state. Never mutates."""
    key_id, data, sig, p = parse_envelope(envelope)
    kind = p.get("type")
    digest = hashlib.sha256(data).hexdigest()
    if kind == TRANSITION_TYPE:
        return _apply_transition(state, key_id, data, sig, p, digest)
    if kind == MANIFEST_TYPE:
        return _apply_manifest(state, key_id, data, sig, p, digest)
    raise ChainError("malformed", "unknown record type")


def _apply_transition(state, key_id, data, sig, p, digest) -> ChainState:
    expected = {
        "type",
        "channel",
        "scope",
        "previous_epoch",
        "epoch",
        "key_id",
        "public_key",
        "revoked_key_ids",
        "initial_manifest_digest",
    }
    if set(p) != expected:
        raise ChainError("invalid_transition", "unexpected fields")
    root = state.root_public_keys.get(key_id)
    if root is None:
        raise ChainError("bad_signature", "unknown root key")
    _verify(root, data, sig)
    _check_common(p, state)
    epoch, prev = p["epoch"], p["previous_epoch"]
    if not (_is_int(epoch) and _is_int(prev)) or epoch < 1 or epoch > MAX_SEQUENCE:
        raise ChainError("invalid_transition", "bad epoch")
    if epoch <= state.epoch:
        if epoch == state.epoch and digest == state.transition_digest:
            return state  # idempotent replay of the current epoch's transition
        raise ChainError("old_epoch")
    if prev != state.epoch or epoch != state.epoch + 1:
        raise ChainError("epoch_gap")
    new_key = p["key_id"]
    if not isinstance(new_key, str) or not _KEY_ID.match(new_key):
        raise ChainError("invalid_transition", "bad key id")
    pub = _b64(p["public_key"], "public_key")
    if len(pub) != 32:
        raise ChainError("invalid_transition", "public key must be 32 bytes")
    revoked_list = p["revoked_key_ids"]
    if not isinstance(revoked_list, list) or not all(isinstance(k, str) and _KEY_ID.match(k) for k in revoked_list):
        raise ChainError("invalid_transition", "bad revoked list")
    if not isinstance(p["initial_manifest_digest"], str) or not _HEX64.match(p["initial_manifest_digest"]):
        raise ChainError("invalid_transition", "bad initial digest")
    revoked = set(state.revoked) | set(revoked_list)
    if new_key in revoked:
        raise ChainError("revoked_key")
    if new_key in state.root_public_keys:
        raise ChainError("invalid_transition", "operational key may not reuse a root key id")
    return replace(
        state,
        epoch=epoch,
        sequence=0,
        digest=None,
        key_id=new_key,
        public_key=p["public_key"],
        initial_digest=p["initial_manifest_digest"],
        transition_digest=digest,
        revoked=frozenset(revoked),
    )


MANIFEST_FIELDS = {
    "type",
    "channel",
    "scope",
    "epoch",
    "sequence",
    "predecessor_digest",
    "issued_at",
    "expires_at",
    "min_agent_version",
    "content_digest",
    "content_size",
    "key_id",
}


def validate_manifest_payload(p: dict[str, Any]) -> None:
    if set(p) != MANIFEST_FIELDS:
        raise ChainError("invalid_manifest", "unexpected fields")
    if not _is_int(p["epoch"]) or not 1 <= p["epoch"] <= MAX_SEQUENCE:
        raise ChainError("invalid_manifest", "bad epoch")
    if not _is_int(p["sequence"]) or not 1 <= p["sequence"] <= MAX_SEQUENCE:
        raise ChainError("invalid_manifest", "bad sequence")
    pred = p["predecessor_digest"]
    if pred is not None and (not isinstance(pred, str) or not _HEX64.match(pred)):
        raise ChainError("invalid_manifest", "bad predecessor")
    if (p["sequence"] == 1) != (pred is None):
        raise ChainError("invalid_manifest", "predecessor must be null exactly for sequence 1")
    for t in ("issued_at", "expires_at"):
        if not isinstance(p[t], str) or not _TIME.match(p[t]):
            raise ChainError("invalid_manifest", f"bad {t}")
        try:
            _epoch_seconds(p[t])
        except ChainError:
            raise ChainError("invalid_manifest", f"bad {t}") from None
    if p["issued_at"] >= p["expires_at"]:
        raise ChainError("invalid_manifest", "expires before issue")
    if not isinstance(p["min_agent_version"], str) or not _SEMVER.match(p["min_agent_version"]):
        raise ChainError("invalid_manifest", "bad min_agent_version")
    if not isinstance(p["content_digest"], str) or not _HEX64.match(p["content_digest"]):
        raise ChainError("invalid_manifest", "bad content digest")
    if not _is_int(p["content_size"]) or not 0 < p["content_size"] <= MAX_BUNDLE_BYTES:
        raise ChainError("invalid_manifest", "bad content size")


def _apply_manifest(state, key_id, data, sig, p, digest) -> ChainState:
    validate_manifest_payload(p)
    _check_common(p, state)
    if p["epoch"] < state.epoch:
        raise ChainError("old_epoch")
    if p["epoch"] > state.epoch or state.public_key is None:
        raise ChainError("missing_transition")
    if key_id != state.key_id or p["key_id"] != state.key_id or key_id in state.revoked:
        raise ChainError("wrong_key")
    _verify(state.public_key, data, sig)
    seq = p["sequence"]
    if seq == state.sequence:
        if digest == state.digest:
            return state
        raise ChainError("conflict")
    if seq != state.sequence + 1:
        raise ChainError("sequence_gap" if seq > state.sequence else "rollback")
    if seq == 1:
        if digest != state.initial_digest:
            raise ChainError("initial_digest_mismatch")
    elif p["predecessor_digest"] != state.digest:
        raise ChainError("predecessor_mismatch")
    return replace(state, sequence=seq, digest=digest)


@dataclass(frozen=True)
class ActiveBundle:
    epoch: int
    sequence: int
    manifest_digest: str
    content: bytes


def _semver(v: str) -> tuple[int, int, int]:
    m = _SEMVER.match(v)
    if not m:
        raise ChainError("agent_version", "invalid version")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _epoch_seconds(ts: str) -> int:
    from datetime import datetime, timezone

    if not isinstance(ts, str) or not _TIME.match(ts):
        raise ChainError("invalid_time")
    try:
        return int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        raise ChainError("invalid_time") from None


def activate(state: ChainState, envelope: bytes, content: bytes, *, now: str, agent_version: str) -> ActiveBundle:
    """Activate only the verified head manifest's bundle (UPD-003a)."""
    _, data, _, p = parse_envelope(envelope)
    digest = hashlib.sha256(data).hexdigest()
    if p.get("type") != MANIFEST_TYPE or digest != state.digest or p.get("epoch") != state.epoch:
        raise ChainError("not_head")
    validate_manifest_payload(p)
    t = _epoch_seconds(now)
    if t + CLOCK_SKEW_SECONDS < _epoch_seconds(p["issued_at"]):
        raise ChainError("not_yet_valid")
    if t > _epoch_seconds(p["expires_at"]):
        raise ChainError("expired")
    if len(content) != p["content_size"] or hashlib.sha256(content).hexdigest() != p["content_digest"]:
        raise ChainError("content_digest")
    if _semver(agent_version) < _semver(p["min_agent_version"]):
        raise ChainError("agent_version")
    return ActiveBundle(state.epoch, state.sequence, digest, bytes(content))

"""Apple App Attest verification (server side).

An attestation proves, with an Apple-signed certificate chain, that a P-256 key
lives in the Secure Enclave of a device running the genuine app (`app_id` =
TeamID.BundleID). Each later assertion is that key's signature over data the
server chose, with a strictly increasing counter. A jailbreak tweak can hide
files from the app, but it cannot produce these without the device key.

Follows Apple's "Validating apps that connect to your server". All parsing is
bounded; any doubt is a rejection with a stable error code.
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

NONCE_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
AAGUID_PRODUCTION = b"appattest" + b"\x00" * 7
AAGUID_DEVELOPMENT = b"appattestdevelop"
MAX_CBOR_BYTES = 16 * 1024
MAX_DEPTH = 8
MAX_ITEMS = 64


class AttestError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Attested:
    public_key: bytes  # uncompressed P-256 point (65 bytes)
    counter: int
    environment: str  # production | development


# ------------------------------------------------------------------ CBOR


def cbor_decode(data: bytes) -> Any:
    """Definite-length CBOR subset used by App Attest: ints, bytes, text, arrays, maps, bools, null."""
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_CBOR_BYTES:
        raise AttestError("malformed")
    value, end = _item(bytes(data), 0, 0)
    if end != len(data):
        raise AttestError("malformed")
    return value


def _length(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    if ai not in sizes or pos + sizes[ai] > len(data):
        raise AttestError("malformed")  # indefinite lengths (31) and reserved values are refused
    n = sizes[ai]
    return int.from_bytes(data[pos:pos + n], "big"), pos + n


def _item(data: bytes, pos: int, depth: int) -> tuple[Any, int]:
    if depth > MAX_DEPTH or pos >= len(data):
        raise AttestError("malformed")
    major, ai = data[pos] >> 5, data[pos] & 0x1F
    pos += 1
    if major == 7:
        simple = {20: False, 21: True, 22: None}
        if ai not in simple:
            raise AttestError("malformed")
        return simple[ai], pos
    n, pos = _length(data, pos, ai)
    if major == 0:
        return n, pos
    if major == 1:
        return -1 - n, pos
    if major in (2, 3):
        if n > len(data) - pos:
            raise AttestError("malformed")
        raw = data[pos:pos + n]
        if major == 2:
            return raw, pos + n
        try:
            return raw.decode("utf-8"), pos + n
        except UnicodeDecodeError:
            raise AttestError("malformed") from None
    if major == 4:
        if n > MAX_ITEMS:
            raise AttestError("malformed")
        out = []
        for _ in range(n):
            v, pos = _item(data, pos, depth + 1)
            out.append(v)
        return out, pos
    if major == 5:
        if n > MAX_ITEMS:
            raise AttestError("malformed")
        m: dict[Any, Any] = {}
        for _ in range(n):
            k, pos = _item(data, pos, depth + 1)
            v, pos = _item(data, pos, depth + 1)
            if not isinstance(k, (str, int)) or k in m:
                raise AttestError("malformed")
            m[k] = v
        return m, pos
    raise AttestError("malformed")  # tags (6) are not used by App Attest


# ------------------------------------------------------------------ helpers


def _auth_data(auth: Any, app_id: str) -> tuple[int, bytes]:
    if not isinstance(auth, bytes) or len(auth) < 37:
        raise AttestError("malformed")
    if auth[:32] != hashlib.sha256(app_id.encode("utf-8")).digest():
        raise AttestError("app_id_mismatch")
    return int.from_bytes(auth[33:37], "big"), auth[37:]


def _nonce_from_extension(leaf: x509.Certificate) -> bytes:
    try:
        raw = leaf.extensions.get_extension_for_oid(NONCE_OID).value.value  # type: ignore[attr-defined]
    except x509.ExtensionNotFound:
        raise AttestError("nonce_mismatch") from None
    # SEQUENCE { [1] EXPLICIT { OCTET STRING (32 bytes) } }: exactly this shape, nothing else.
    if not isinstance(raw, bytes) or len(raw) != 38 or raw[:6] != bytes([0x30, 0x24, 0xA1, 0x22, 0x04, 0x20]):
        raise AttestError("nonce_mismatch")
    return raw[6:]


def _valid_at(c: x509.Certificate, now: datetime.datetime) -> bool:
    return c.not_valid_before_utc <= now <= c.not_valid_after_utc


# ------------------------------------------------------------------ public API


def verify_attestation(attestation: bytes, *, challenge_digest: bytes, key_id: bytes, app_id: str, root_pem: str,
                       allow_development: bool, now: datetime.datetime) -> Attested:
    obj = cbor_decode(attestation)
    if not isinstance(obj, dict) or obj.get("fmt") != "apple-appattest" or set(obj) != {"fmt", "attStmt", "authData"}:
        raise AttestError("malformed")
    stmt, auth = obj["attStmt"], obj["authData"]
    if not isinstance(stmt, dict) or not isinstance(stmt.get("x5c"), list) or len(stmt["x5c"]) != 2:
        raise AttestError("malformed")
    try:
        leaf = x509.load_der_x509_certificate(stmt["x5c"][0])
        intermediate = x509.load_der_x509_certificate(stmt["x5c"][1])
        root = x509.load_pem_x509_certificate(root_pem.encode())
    except (ValueError, TypeError):
        raise AttestError("malformed") from None

    # 1. Chain: leaf <- intermediate <- pinned root, all valid now.
    try:
        intermediate.verify_directly_issued_by(root)
        leaf.verify_directly_issued_by(intermediate)
    except (ValueError, TypeError, InvalidSignature):
        raise AttestError("bad_chain") from None
    if not all(_valid_at(c, now) for c in (leaf, intermediate, root)):
        raise AttestError("bad_chain")

    # 2-4. The nonce in the leaf must commit to authData and our one-time challenge
    # (clientDataHash = SHA-256 of the challenge; only that digest is ever stored).
    if not isinstance(auth, bytes):
        raise AttestError("malformed")
    if _nonce_from_extension(leaf) != hashlib.sha256(auth + challenge_digest).digest():
        raise AttestError("nonce_mismatch")

    # 5. The key ID is the SHA-256 of the leaf's public key.
    pub = leaf.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise AttestError("bad_chain")
    point = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    if hashlib.sha256(point).digest() != key_id:
        raise AttestError("key_id_mismatch")

    # 6-9. authData: our app ID, a fresh key (counter 0), the environment, this credential.
    counter, rest = _auth_data(auth, app_id)
    if counter != 0:
        raise AttestError("counter_not_zero")
    if len(rest) < 18:
        raise AttestError("malformed")
    aaguid, cred_len = rest[:16], int.from_bytes(rest[16:18], "big")
    if aaguid == AAGUID_PRODUCTION:
        env = "production"
    elif aaguid == AAGUID_DEVELOPMENT and allow_development:
        env = "development"
    else:
        raise AttestError("bad_environment")
    if rest[18:18 + cred_len] != key_id or cred_len != 32:
        raise AttestError("key_id_mismatch")
    return Attested(public_key=point, counter=0, environment=env)


def verify_assertion(assertion: bytes, *, client_data: bytes, public_key: bytes, previous_counter: int, app_id: str) -> int:
    """Returns the new counter. The signature covers sha256(authenticatorData || sha256(client_data))."""
    obj = cbor_decode(assertion)
    if not isinstance(obj, dict) or set(obj) != {"signature", "authenticatorData"}:
        raise AttestError("malformed")
    sig, auth = obj["signature"], obj["authenticatorData"]
    if not isinstance(sig, bytes) or not isinstance(auth, bytes):
        raise AttestError("malformed")
    nonce = hashlib.sha256(auth + hashlib.sha256(client_data).digest()).digest()
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
        key.verify(sig, nonce, ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature):
        raise AttestError("bad_signature") from None
    counter, _ = _auth_data(auth, app_id)
    if counter <= previous_counter:
        raise AttestError("counter_replayed")
    return counter

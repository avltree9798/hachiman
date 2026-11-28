"""RS256 JWT verification for Cloudflare Access / OIDC (REQ-CLD-011).

Fails closed: unknown algorithms, missing claims, unknown keys and JWKS
outages all reject. Identity headers are never trusted without a verified
signature. Only RS256 with keys of at least 2048 bits is accepted. The
algorithm is pinned here and never taken from the token alone.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from typing import Any, Awaitable, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers

MAX_TOKEN_BYTES = 16 * 1024
LEEWAY_SECONDS = 60
MIN_RSA_BITS = 2048
MIN_REFRESH_INTERVAL = 60


class JwtError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _b64u_decode(part: str) -> bytes:
    if not part or len(part) > MAX_TOKEN_BYTES:
        raise JwtError("malformed")
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError):
        raise JwtError("malformed") from None


def _json_part(part: str) -> dict[str, Any]:
    try:
        value = json.loads(_b64u_decode(part))
    except (ValueError, UnicodeDecodeError):
        raise JwtError("malformed") from None
    if not isinstance(value, dict):
        raise JwtError("malformed")
    return value


Fetcher = Callable[[str], Awaitable[Any]]


class JwksCache:
    """Per-isolate public key cache. Holds only public keys (shared, immutable
    data), never request identity (REQ-CLD-006)."""

    def __init__(self, url: str, fetcher: Fetcher, *, ttl_seconds: int = 600) -> None:
        self.url = url
        self._fetch = fetcher
        self.ttl = ttl_seconds
        self._keys: dict[str, RSAPublicKey] = {}
        self._fetched_at = 0.0
        # Refreshes triggered by an unknown kid are rate-limited separately so
        # a rotation is picked up promptly, but random kids cannot hammer JWKS.
        self._last_refresh_attempt = float("-inf")

    async def _refresh(self) -> None:
        try:
            doc = await self._fetch(self.url)
        except Exception:
            raise JwtError("jwks_unavailable") from None
        keys: dict[str, RSAPublicKey] = {}
        for k in (doc or {}).get("keys", []) if isinstance(doc, dict) else []:
            if not isinstance(k, dict) or k.get("kty") != "RSA" or not isinstance(k.get("kid"), str):
                continue
            if k.get("alg") not in (None, "RS256") or k.get("use") not in (None, "sig"):
                continue
            try:
                n = int.from_bytes(_b64u_decode(k["n"]), "big")
                e = int.from_bytes(_b64u_decode(k["e"]), "big")
                pub = RSAPublicNumbers(e, n).public_key()
            except (JwtError, KeyError, TypeError, ValueError):
                continue
            if pub.key_size < MIN_RSA_BITS:
                continue
            keys[k["kid"]] = pub
        self._keys = keys
        self._fetched_at = time.monotonic()

    async def get(self, kid: str) -> RSAPublicKey:
        now = time.monotonic()
        if not self._keys or now - self._fetched_at > self.ttl:
            await self._refresh()
        key = self._keys.get(kid)
        if key is None and now - self._last_refresh_attempt >= MIN_REFRESH_INTERVAL:
            self._last_refresh_attempt = now
            await self._refresh()  # possible rotation; rate-limited
            key = self._keys.get(kid)
        if key is None:
            raise JwtError("unknown_key")
        return key


class JwtVerifier:
    def __init__(self, *, issuer: str, audience: str, jwks: JwksCache, extra_header: frozenset[str] = frozenset()) -> None:
        if not issuer or not audience:
            raise ValueError("issuer and audience are required")
        self.issuer = issuer
        self.audience = audience
        self.jwks = jwks
        # Informational header fields a specific issuer adds (GitHub: x5t). Never key-selecting ones.
        assert not extra_header & {"jku", "jwk", "x5u", "x5c", "crit"}
        self.allowed_header = frozenset({"alg", "kid", "typ"}) | extra_header

    async def verify(self, token: Any) -> dict[str, Any]:
        if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
            raise JwtError("malformed")
        parts = token.split(".")
        if len(parts) != 3:
            raise JwtError("malformed")
        header = _json_part(parts[0])
        claims = _json_part(parts[1])
        signature = _b64u_decode(parts[2]) if parts[2] else b""
        if header.get("alg") != "RS256":
            raise JwtError("unsupported_alg")
        if set(header) - self.allowed_header:
            raise JwtError("unsupported_header")  # e.g. crit, jku, x5u, embedded jwk
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise JwtError("unknown_key")
        key = await self.jwks.get(kid)
        try:
            key.verify(signature, f"{parts[0]}.{parts[1]}".encode(), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise JwtError("bad_signature") from None

        now = time.time()
        if claims.get("iss") != self.issuer:
            raise JwtError("invalid_issuer")
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if self.audience not in auds:
            raise JwtError("invalid_audience")
        exp = claims.get("exp")
        if type(exp) not in (int, float) or now > exp + LEEWAY_SECONDS:
            raise JwtError("expired")
        nbf = claims.get("nbf")
        if nbf is not None and (type(nbf) not in (int, float) or now + LEEWAY_SECONDS < nbf):
            raise JwtError("not_yet_valid")
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub or len(sub) > 255:
            raise JwtError("invalid_subject")
        return claims

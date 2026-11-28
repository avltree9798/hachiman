import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from auth.jwt import JwksCache, JwtVerifier, JwtError

ISS = "https://team.cloudflareaccess.com"
AUD = "aud-tag-123"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk(key, kid):
    n = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
            "n": b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": b64u(n.e.to_bytes(3, "big"))}


def sign(claims, key=KEY, kid="k1", alg="RS256", header_extra=None):
    header = {"alg": alg, "kid": kid, "typ": "JWT", **(header_extra or {})}
    signing_input = f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(claims).encode())}".encode()
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()) if alg == "RS256" else b""
    return signing_input.decode() + "." + b64u(sig)


def claims(**kw):
    now = int(time.time())
    c = {"iss": ISS, "aud": [AUD], "sub": "user-1", "email": "a@example.com", "iat": now, "nbf": now - 1, "exp": now + 300}
    c.update(kw)
    return c


class FakeFetcher:
    def __init__(self, keys):
        self.keys = keys
        self.calls = 0
        self.fail = False

    async def __call__(self, url):
        self.calls += 1
        if self.fail:
            raise RuntimeError("network down")
        return {"keys": self.keys}


@pytest.fixture
def fetcher():
    return FakeFetcher([jwk(KEY, "k1")])


@pytest.fixture
def verifier(fetcher):
    return JwtVerifier(issuer=ISS, audience=AUD, jwks=JwksCache(f"{ISS}/cdn-cgi/access/certs", fetcher, ttl_seconds=300))


async def test_valid_token_returns_subject(verifier):
    c = await verifier.verify(sign(claims()))
    assert c["sub"] == "user-1" and c["email"] == "a@example.com"


@pytest.mark.parametrize(
    "token_fn,code",
    [
        (lambda: sign(claims(iss="https://evil.example")), "invalid_issuer"),
        (lambda: sign(claims(aud=["other"])), "invalid_audience"),
        (lambda: sign(claims(aud="other")), "invalid_audience"),
        (lambda: sign(claims(exp=int(time.time()) - 120)), "expired"),
        (lambda: sign(claims(nbf=int(time.time()) + 600)), "not_yet_valid"),
        (lambda: sign(claims(), key=OTHER), "bad_signature"),
        (lambda: sign(claims(), alg="none"), "unsupported_alg"),
        (lambda: sign(claims(), alg="HS256"), "unsupported_alg"),
        (lambda: sign(claims(sub="")), "invalid_subject"),
        (lambda: sign({k: v for k, v in claims().items() if k != "exp"}), "expired"),
        (lambda: sign(claims(exp="never")), "expired"),
        (lambda: sign(claims(), header_extra={"crit": ["x"]}), "unsupported_header"),
        (lambda: "a.b", "malformed"),
        (lambda: "", "malformed"),
        (lambda: "x" * 20000, "malformed"),
        (lambda: "eyJ.eyJ.%%%", "malformed"),
    ],
)
async def test_rejections(verifier, token_fn, code):
    with pytest.raises(JwtError) as e:
        await verifier.verify(token_fn())
    assert e.value.code == code


async def test_unknown_kid_refreshes_once_then_fails(verifier, fetcher):
    await verifier.verify(sign(claims()))
    assert fetcher.calls == 1
    with pytest.raises(JwtError) as e:
        await verifier.verify(sign(claims(), kid="rotated"))
    assert e.value.code == "unknown_key"
    assert fetcher.calls == 2
    # Repeated unknown kids must not hammer the JWKS endpoint.
    with pytest.raises(JwtError):
        await verifier.verify(sign(claims(), kid="rotated2"))
    assert fetcher.calls == 2


async def test_key_rotation_picked_up(verifier, fetcher):
    await verifier.verify(sign(claims()))
    fetcher.keys = [jwk(KEY, "k1"), jwk(OTHER, "k2")]
    verifier.jwks._last_refresh_attempt = float("-inf")  # never refreshed (0 would depend on machine uptime)
    c = await verifier.verify(sign(claims(), key=OTHER, kid="k2"))
    assert c["sub"] == "user-1"


async def test_fails_closed_when_jwks_unavailable(fetcher):
    fetcher.fail = True
    v = JwtVerifier(issuer=ISS, audience=AUD, jwks=JwksCache("u", fetcher, ttl_seconds=300))
    with pytest.raises(JwtError) as e:
        await v.verify(sign(claims()))
    assert e.value.code == "jwks_unavailable"


async def test_rejects_weak_or_malformed_jwks_keys():
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    v = JwtVerifier(issuer=ISS, audience=AUD, jwks=JwksCache("u", FakeFetcher([jwk(weak, "k1"), {"kty": "EC", "kid": "k3"}]), ttl_seconds=300))
    with pytest.raises(JwtError) as e:
        await v.verify(sign(claims(), key=weak))
    assert e.value.code == "unknown_key"

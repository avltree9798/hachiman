"""App Attest verification against a test chain built here (production pins Apple's root)."""

import datetime
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from auth.app_attest import (
    AttestError, cbor_decode, verify_assertion, verify_attestation,
)

APP_ID = "W6RB25ZNB7.uk.co.avltree9798.hachiman.companion"
NOW = datetime.datetime(2026, 11, 28, 12, tzinfo=datetime.timezone.utc)
NONCE_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")


# --- minimal CBOR encoder for the tests ---
def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError


def cbor(v):
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        return _head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(v)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(subject, issuer, pub, signer, *, ca, ext=None, days=(-1, 365)):
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(pub)
         .serial_number(x509.random_serial_number())
         .not_valid_before(NOW + datetime.timedelta(days=days[0])).not_valid_after(NOW + datetime.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ext is not None:
        b = b.add_extension(x509.UnrecognizedExtension(NONCE_OID, ext), critical=False)
    return b.sign(signer, hashes.SHA256() if not ca else hashes.SHA384())


class Chain:
    def __init__(self):
        self.root_key = ec.generate_private_key(ec.SECP384R1())
        self.root = cert("Test App Attestation Root CA", "Test App Attestation Root CA", self.root_key.public_key(), self.root_key, ca=True, days=(-10, 3650))
        self.int_key = ec.generate_private_key(ec.SECP384R1())
        self.intermediate = cert("Test App Attestation CA 1", "Test App Attestation Root CA", self.int_key.public_key(), self.root_key, ca=True, days=(-10, 3650))
        self.device_key = ec.generate_private_key(ec.SECP256R1())
        point = self.device_key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.key_id = hashlib.sha256(point).digest()

    @property
    def root_pem(self):
        return self.root.public_bytes(serialization.Encoding.PEM).decode()

    def auth_data(self, *, app_id=APP_ID, counter=0, aaguid=b"appattestdevelop", cred=None):
        cred = self.key_id if cred is None else cred
        return (hashlib.sha256(app_id.encode()).digest() + b"\x41" + counter.to_bytes(4, "big") + aaguid
                + len(cred).to_bytes(2, "big") + cred + cbor({1: 2}))

    def attestation(self, challenge, *, nonce_override=None, root_signed_leaf=False, **ad):
        auth = self.auth_data(**ad)
        nonce = nonce_override or hashlib.sha256(auth + hashlib.sha256(challenge).digest()).digest()
        ext = bytes([0x30, 0x24, 0xA1, 0x22, 0x04, 0x20]) + nonce  # SEQUENCE { [1] { OCTET STRING nonce } }
        signer = self.root_key if root_signed_leaf else self.int_key
        leaf = cert("leaf", "Test App Attestation CA 1", self.device_key.public_key(), signer, ca=False, ext=ext)
        x5c = [leaf.public_bytes(serialization.Encoding.DER), self.intermediate.public_bytes(serialization.Encoding.DER)]
        return cbor({"fmt": "apple-appattest", "attStmt": {"x5c": x5c, "receipt": b"r"}, "authData": auth})

    def assertion(self, client_data, counter, *, app_id=APP_ID):
        auth = hashlib.sha256(app_id.encode()).digest() + b"\x40" + counter.to_bytes(4, "big")
        nonce = hashlib.sha256(auth + hashlib.sha256(client_data).digest()).digest()
        sig = self.device_key.sign(nonce, ec.ECDSA(hashes.SHA256()))
        return cbor({"signature": sig, "authenticatorData": auth})


@pytest.fixture
def chain():
    return Chain()


def attest(chain, challenge=b"c" * 32, **kw):
    return verify_attestation(chain.attestation(challenge, **{k: v for k, v in kw.items() if k in ("nonce_override", "root_signed_leaf", "app_id", "counter", "aaguid", "cred")}),
                              challenge_digest=hashlib.sha256(challenge).digest(), key_id=kw.get("key_id", chain.key_id), app_id=APP_ID,
                              root_pem=chain.root_pem, allow_development=kw.get("allow_development", True), now=NOW)


def test_valid_attestation_yields_the_device_key(chain):
    out = attest(chain)
    assert out.environment == "development" and out.counter == 0
    assert hashlib.sha256(out.public_key).digest() == chain.key_id


@pytest.mark.parametrize("kw,code", [
    ({"nonce_override": b"\x00" * 32}, "nonce_mismatch"),
    ({"app_id": "W6RB25ZNB7.evil.app"}, "app_id_mismatch"),
    ({"counter": 1}, "counter_not_zero"),
    ({"aaguid": b"x" * 16}, "bad_environment"),
    ({"cred": b"\x01" * 32}, "key_id_mismatch"),
    ({"key_id": b"\x02" * 32}, "key_id_mismatch"),
    ({"root_signed_leaf": True}, "bad_chain"),
    ({"allow_development": False}, "bad_environment"),
])
def test_attestation_failures(chain, kw, code):
    with pytest.raises(AttestError) as e:
        attest(chain, **kw)
    assert e.value.code == code


def test_foreign_root_and_garbage_are_rejected(chain):
    other = Chain()
    with pytest.raises(AttestError) as e:
        verify_attestation(chain.attestation(b"c" * 32), challenge_digest=hashlib.sha256(b"c" * 32).digest(), key_id=chain.key_id, app_id=APP_ID,
                           root_pem=other.root_pem, allow_development=True, now=NOW)
    assert e.value.code == "bad_chain"
    for junk in (b"", b"\xff", cbor({"fmt": "none"}), b"\x5b" + b"\xff" * 8, cbor([1] * 5)):
        with pytest.raises(AttestError):
            verify_attestation(junk, challenge_digest=hashlib.sha256(b"c" * 32).digest(), key_id=chain.key_id, app_id=APP_ID, root_pem=chain.root_pem,
                               allow_development=True, now=NOW)


def test_assertions_are_bound_to_the_data_and_strictly_counted(chain):
    out = attest(chain)
    data = b"challenge" + hashlib.sha256(b'{"platform":"ios"}').digest()
    assert verify_assertion(chain.assertion(data, 1), client_data=data, public_key=out.public_key, previous_counter=0, app_id=APP_ID) == 1
    with pytest.raises(AttestError) as e:  # replayed counter
        verify_assertion(chain.assertion(data, 1), client_data=data, public_key=out.public_key, previous_counter=1, app_id=APP_ID)
    assert e.value.code == "counter_replayed"
    with pytest.raises(AttestError) as e:  # different body
        verify_assertion(chain.assertion(data, 2), client_data=data + b"x", public_key=out.public_key, previous_counter=1, app_id=APP_ID)
    assert e.value.code == "bad_signature"
    with pytest.raises(AttestError) as e:
        verify_assertion(chain.assertion(data, 2, app_id="W6RB25ZNB7.evil"), client_data=data, public_key=out.public_key, previous_counter=1, app_id=APP_ID)
    assert e.value.code == "app_id_mismatch"
    other = Chain()
    with pytest.raises(AttestError) as e:  # signed by a different device key
        verify_assertion(other.assertion(data, 5), client_data=data, public_key=out.public_key, previous_counter=1, app_id=APP_ID)
    assert e.value.code == "bad_signature"


def test_cbor_decoder_is_bounded():
    assert cbor_decode(cbor({"a": [1, b"x", "s", True]})) == {"a": [1, b"x", "s", True]}
    for bad in (b"\x9f", b"\x81" * 40 + b"\x00", b"\x5a\xff\xff\xff\xff", b"\x01\x02"):
        with pytest.raises(AttestError):
            cbor_decode(bad)


def test_pinned_apple_root_is_intact():
    from auth.apple_roots import APP_ATTEST_ROOT_PEM

    c = x509.load_pem_x509_certificate(APP_ATTEST_ROOT_PEM.encode())
    assert "Apple App Attestation Root CA" in c.subject.rfc4514_string()

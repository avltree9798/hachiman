import base64
import hashlib
import json

import pytest

from services.policy_chain import (
    MAX_SEQUENCE,
    ChainError,
    ChainState,
    Signer,
    activate,
    apply_record,
    make_manifest,
    make_transition,
)

NOW = "2026-11-27T12:00:00Z"
ROOT = Signer.from_seed(b"\x01" * 32, "root-1")
OP1 = Signer.from_seed(b"\x02" * 32, "op-1")
OP2 = Signer.from_seed(b"\x03" * 32, "op-2")
EVIL = Signer.from_seed(b"\x04" * 32, "root-1")  # claims the root key id
BUNDLE_1 = b'{"rules":[]}'
BUNDLE_2 = b'{"rules":[1]}'


def manifest(signer, seq, pred, bundle=BUNDLE_1, epoch=1, scope="public", expires="2027-01-01T00:00:00Z", **kw):
    return make_manifest(
        signer,
        channel="public",
        scope=scope,
        epoch=epoch,
        sequence=seq,
        predecessor_digest=pred,
        issued_at="2026-11-01T00:00:00Z",
        expires_at=expires,
        min_agent_version=kw.pop("min_agent_version", "1.0.0"),
        content=bundle,
        **kw,
    )


def genesis(initial_digest, epoch=1, prev=0, key=OP1, root=ROOT, revoked=()):
    return make_transition(
        root,
        channel="public",
        scope="public",
        previous_epoch=prev,
        epoch=epoch,
        operational=key,
        revoked_key_ids=list(revoked),
        initial_manifest_digest=initial_digest,
    )


def fresh():
    return ChainState.initial(channel="public", scope="public", root_public_keys={ROOT.key_id: ROOT.public_b64})


def build_epoch1():
    m1 = manifest(OP1, 1, None)
    t1 = genesis(m1.digest)
    m2 = manifest(OP1, 2, m1.digest, BUNDLE_2)
    return t1, m1, m2


def test_happy_path_genesis_then_contiguous_manifests():
    t1, m1, m2 = build_epoch1()
    s = fresh()
    for r in (t1, m1, m2):
        s = apply_record(s, r.envelope)
    assert (s.epoch, s.sequence, s.digest) == (1, 2, m2.digest)
    active = activate(s, m2.envelope, BUNDLE_2, now=NOW, agent_version="1.2.0")
    assert active.content == BUNDLE_2


def test_idempotent_reapply_same_manifest():
    t1, m1, _ = build_epoch1()
    s = apply_record(apply_record(fresh(), t1.envelope), m1.envelope)
    assert apply_record(s, m1.envelope) == s


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda t1, m1, m2: [t1, m1, manifest(OP1, 2, m1.digest, b"other")], None),  # sanity: valid
        (lambda t1, m1, m2: [t1, m1, m2, manifest(OP1, 2, m1.digest, b"conflict")], "conflict"),
        (lambda t1, m1, m2: [t1, m1, manifest(OP1, 3, m1.digest)], "sequence_gap"),
        (lambda t1, m1, m2: [t1, m1, manifest(OP1, 2, "0" * 64)], "predecessor_mismatch"),
        (lambda t1, m1, m2: [t1, manifest(OP1, 1, None, b"not-initial")], "initial_digest_mismatch"),
        (lambda t1, m1, m2: [t1, m1, manifest(OP2, 2, m1.digest)], "wrong_key"),
        (lambda t1, m1, m2: [m1], "missing_transition"),
        (lambda t1, m1, m2: [genesis(m1.digest, root=EVIL)], "bad_signature"),
        (lambda t1, m1, m2: [t1, manifest(OP1, 1, None, scope="deployment-x")], "scope_mismatch"),
        (lambda t1, m1, m2: [t1, m1, manifest(OP1, MAX_SEQUENCE + 1, m1.digest)], "invalid_manifest"),
        (lambda t1, m1, m2: [genesis(m1.digest, epoch=2, prev=1)], "epoch_gap"),
    ],
)
def test_chain_rejections(mutate, code):
    t1, m1, m2 = build_epoch1()
    records = mutate(t1, m1, m2)
    s = fresh()
    if code is None:
        for r in records:
            s = apply_record(s, r.envelope)
        return
    with pytest.raises(ChainError) as exc:
        for r in records:
            s = apply_record(s, r.envelope)
    assert exc.value.code == code


def test_tampered_payload_rejected():
    t1, m1, _ = build_epoch1()
    s = apply_record(fresh(), t1.envelope)
    env = json.loads(m1.envelope)
    payload = json.loads(base64.b64decode(env["payload"]))
    payload["content_size"] = 1
    env["payload"] = base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(ChainError) as exc:
        apply_record(s, json.dumps(env).encode())
    assert exc.value.code == "bad_signature"


def test_epoch_rotation_rejects_old_epoch_and_revoked_key():
    t1, m1, m2 = build_epoch1()
    e2m1 = manifest(OP2, 1, None, BUNDLE_2, epoch=2)
    t2 = genesis(e2m1.digest, epoch=2, prev=1, key=OP2, revoked=["op-1"])
    s = fresh()
    for r in (t1, m1, t2, e2m1):
        s = apply_record(s, r.envelope)
    assert (s.epoch, s.sequence) == (2, 1)
    with pytest.raises(ChainError) as exc:
        apply_record(s, m2.envelope)  # valid old-epoch manifest, now stale
    assert exc.value.code == "old_epoch"
    with pytest.raises(ChainError) as exc:
        apply_record(s, t1.envelope)  # replayed old transition
    assert exc.value.code == "old_epoch"
    # a transition re-authorising a revoked key is rejected
    t3 = genesis("1" * 64, epoch=3, prev=2, key=OP1)
    with pytest.raises(ChainError) as exc:
        apply_record(s, t3.envelope)
    assert exc.value.code == "revoked_key"


def test_multiple_rotations_skip_abandoned_epoch_content():
    _, m1, _ = build_epoch1()
    t1 = genesis(m1.digest)
    e2m1 = manifest(OP2, 1, None, epoch=2)
    t2 = genesis(e2m1.digest, epoch=2, prev=1, key=OP2, revoked=["op-1"])
    op3 = Signer.from_seed(b"\x05" * 32, "op-3")
    e3m1 = manifest(op3, 1, None, BUNDLE_2, epoch=3)
    t3 = genesis(e3m1.digest, epoch=3, prev=2, key=op3, revoked=["op-2"])
    s = fresh()
    for r in (t1, t2, t3, e3m1):  # never saw epoch-1/2 content: allowed after root transitions
        s = apply_record(s, r.envelope)
    assert (s.epoch, s.sequence, s.digest) == (3, 1, e3m1.digest)


def test_activation_checks():
    t1, m1, _ = build_epoch1()
    s = apply_record(apply_record(fresh(), t1.envelope), m1.envelope)
    with pytest.raises(ChainError, match="content_digest"):
        activate(s, m1.envelope, b"tampered", now=NOW, agent_version="1.0.0")
    with pytest.raises(ChainError, match="expired"):
        activate(s, m1.envelope, BUNDLE_1, now="2027-01-01T00:00:01Z", agent_version="1.0.0")
    with pytest.raises(ChainError, match="not_yet_valid"):
        activate(s, m1.envelope, BUNDLE_1, now="2026-10-31T23:00:00Z", agent_version="1.0.0")
    with pytest.raises(ChainError, match="agent_version"):
        m = manifest(OP1, 1, None, min_agent_version="2.0.0")
        s2 = apply_record(apply_record(fresh(), genesis(m.digest).envelope), m.envelope)
        activate(s2, m.envelope, BUNDLE_1, now=NOW, agent_version="1.9.9")
    with pytest.raises(ChainError, match="not_head"):
        t1b, m1b, m2b = build_epoch1()
        s3 = fresh()
        for r in (t1b, m1b, m2b):
            s3 = apply_record(s3, r.envelope)
        activate(s3, m1b.envelope, BUNDLE_1, now=NOW, agent_version="1.0.0")


@pytest.mark.parametrize(
    "envelope",
    [b"", b"[]", b"{}", b'{"payload":"!!","signature":"x","key_id":"k"}', b"x" * (70 * 1024)],
)
def test_malformed_envelopes(envelope):
    with pytest.raises(ChainError):
        apply_record(fresh(), envelope)


def test_manifest_digest_is_sha256_of_signed_payload_bytes():
    _, m1, _ = build_epoch1()
    env = json.loads(m1.envelope)
    assert m1.digest == hashlib.sha256(base64.b64decode(env["payload"])).hexdigest()


# Hand-written intent for each cross-language scenario (the fixture is generated,
# so these expectations stop it silently drifting).
FIXTURE_INTENT = {
    "happy_path": ("ok", 3),
    "expired_intermediate_ok": ("ok", 3),
    "rotation_skips_old_content": ("ok", 1),
    "idempotent_replay": ("ok", 2),
    "conflicting_digest": ("error", "conflict"),
    "skipped_sequence": ("error", "sequence_gap"),
    "stale_old_epoch_replay": ("error", "old_epoch"),
    "forged_transition": ("error", "bad_signature"),
    "wrong_scope": ("error", "scope_mismatch"),
    "huge_sequence": ("error", "invalid_manifest"),
    "manifest_before_transition": ("error", "missing_transition"),
    "expired_final": ("activation_error", "expired"),
    "content_mismatch": ("activation_error", "content_digest"),
    "revoked_key_reauthorised": ("error", "revoked_key"),
}


def test_cross_language_fixture_matches_intent_and_current_code():
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "rules" / "fixtures" / "policy" / "chain.json"
    data = json.loads(path.read_text())
    assert {s["name"] for s in data["scenarios"]} == set(FIXTURE_INTENT)
    for sc in data["scenarios"]:
        kind, value = FIXTURE_INTENT[sc["name"]]
        exp = sc["expect"]
        if kind == "ok":
            assert exp.get("activated") is True and exp["sequence"] == value, sc["name"]
        elif kind == "error":
            assert exp["error"] == value, sc["name"]
        else:
            assert exp["activation_error"] == value, sc["name"]
        # Re-verify with current code so a stale fixture fails CI.
        s = ChainState.initial(channel=data["channel"], scope=data["scope"], root_public_keys=data["root_keys"])
        got = None
        for i, rec in enumerate(sc["records"]):
            try:
                s = apply_record(s, base64.b64decode(rec))
            except ChainError as e:
                got = {"error": e.code, "at": i}
                break
        if got is None:
            got = {"epoch": s.epoch, "sequence": s.sequence, "digest": s.digest}
            if "content" in sc:
                try:
                    activate(s, base64.b64decode(sc["records"][-1]), base64.b64decode(sc["content"]), now=data["now"], agent_version="1.0.0")
                    got["activated"] = True
                except ChainError as e:
                    got["activation_error"] = e.code
        assert got == exp, sc["name"]


def test_impossible_dates_are_rejected_as_chain_errors():
    m1 = manifest(OP1, 1, None, expires="2027-13-01T00:00:00Z")
    t1 = genesis(m1.digest)
    s = apply_record(fresh(), t1.envelope)
    with pytest.raises(ChainError) as exc:
        apply_record(s, m1.envelope)
    assert exc.value.code == "invalid_manifest"

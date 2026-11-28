import base64

import pytest

from common import ApiError, FixedClock
from services.policies import PolicyService
from services.policy_chain import Signer, make_manifest, make_transition

ROOT = Signer.from_seed(b"\x21" * 32, "dep-root")
OP = Signer.from_seed(b"\x22" * 32, "dep-op-1")
SCOPE = "deployment-acme"
B = [b'{"bundle":%d}' % i for i in range(1, 80)]


@pytest.fixture
def clock():
    return FixedClock("2026-11-27T12:00:00.000000Z")


@pytest.fixture
def svc(db, clock):
    return PolicyService(db, clock, scope=SCOPE, root_keys={ROOT.key_id: ROOT.public_b64})


def man(seq, pred, content, expires="2027-06-01T00:00:00Z"):
    return make_manifest(
        OP, channel="deployment", scope=SCOPE, epoch=1, sequence=seq, predecessor_digest=pred,
        issued_at="2026-11-01T00:00:00Z", expires_at=expires, min_agent_version="1.0.0", content=content,
    )


def chain(n):
    ms = [man(1, None, B[0])]
    for i in range(2, n + 1):
        ms.append(man(i, ms[-1].digest, B[i - 1]))
    t = make_transition(
        ROOT, channel="deployment", scope=SCOPE, previous_epoch=0, epoch=1, operational=OP,
        revoked_key_ids=[], initial_manifest_digest=ms[0].digest,
    )
    return t, ms


def body(records, content):
    return {"records": [base64.b64encode(r.envelope).decode() for r in records], "content_b64": base64.b64encode(content).decode()}


async def test_register_initial_chain_and_append(svc, d1):
    t, ms = chain(3)
    out = await svc.register(body([t, ms[0], ms[1]], B[1]), actor_id="admin", request_id="r")
    assert (out["epoch"], out["sequence"]) == (1, 2)
    out = await svc.register(body([ms[2]], B[2]), actor_id="admin", request_id="r")
    assert out["sequence"] == 3
    assert d1.conn.execute("SELECT count(*) FROM policies").fetchone()[0] == 3
    assert d1.conn.execute("SELECT count(*) FROM audit_log WHERE action='policy.register'").fetchone()[0] == 2


@pytest.mark.parametrize("case", ["gap", "forged", "content", "replay_old", "expired"])
async def test_register_rejects_invalid_chains_atomically(svc, d1, case):
    t, ms = chain(3)
    await svc.register(body([t, ms[0]], B[0]), actor_id="admin", request_id="r")
    if case == "gap":
        b = body([ms[2]], B[2])
    elif case == "forged":
        evil = Signer.from_seed(b"\x99" * 32, "dep-op-1")
        b = body([make_manifest(evil, channel="deployment", scope=SCOPE, epoch=1, sequence=2, predecessor_digest=ms[0].digest,
                                issued_at="2026-11-01T00:00:00Z", expires_at="2027-01-01T00:00:00Z", min_agent_version="1.0.0", content=B[5])], B[5])
    elif case == "content":
        b = body([ms[1]], b"tampered")
    elif case == "expired":
        late = man(2, ms[0].digest, B[1], expires="2026-11-20T00:00:00Z")
        b = body([late], B[1])
    else:
        b = body([ms[0]], B[0])  # nothing new
    with pytest.raises(ApiError) as e:
        await svc.register(b, actor_id="admin", request_id="r")
    assert e.value.status in (409, 422)
    assert d1.conn.execute("SELECT count(*) FROM policies").fetchone()[0] == 1


async def test_device_fetch_pages_history_and_supports_etag(svc):
    t, ms = chain(60)
    # register in chunks (envelope list per request is bounded)
    await svc.register(body([t] + ms[:30], B[29]), actor_id="a", request_id="r")
    await svc.register(body(ms[30:], B[59]), actor_id="a", request_id="r")
    page1 = await svc.device_fetch({})
    assert len(page1["manifests"]) == 50 and page1["complete"] is False and "content_b64" not in page1
    assert len(page1["transitions"]) == 1
    page2 = await svc.device_fetch({"after_epoch": "1", "after_sequence": "50"})
    assert len(page2["manifests"]) == 10 and page2["complete"] is True
    assert base64.b64decode(page2["content_b64"]) == B[59]
    assert page2["transitions"] == []
    assert page2["etag"] == page1["etag"]
    assert await svc.device_fetch({"after_epoch": "1", "after_sequence": "60"}, if_none_match=page2["etag"]) is None


@pytest.mark.parametrize("params", [{"after_epoch": "-1"}, {"after_sequence": "x"}, {"extra": "1"}, {"after_epoch": "1" * 20}])
async def test_device_fetch_validates_params(svc, params):
    with pytest.raises(ApiError):
        await svc.device_fetch(params)


async def test_register_body_validation(svc):
    for bad in [{}, {"records": [], "content_b64": ""}, {"records": ["!!"], "content_b64": "AA=="}, {"records": ["AA=="] * 101, "content_b64": "AA=="}]:
        with pytest.raises(ApiError):
            await svc.register(bad, actor_id="a", request_id="r")


async def test_tampered_stored_head_is_detected(svc, d1):
    t, ms = chain(2)
    await svc.register(body([t, ms[0]], B[0]), actor_id="a", request_id="r")
    d1.conn.execute("UPDATE policies SET digest = ?", ("0" * 64,))
    with pytest.raises(ApiError) as e:
        await svc.register(body([ms[1]], B[1]), actor_id="a", request_id="r")
    assert e.value.status == 500 and e.value.code == "policy_store_integrity"

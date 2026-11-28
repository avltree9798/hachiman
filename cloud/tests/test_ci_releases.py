"""Release uploads from GitHub Actions (OIDC), authorised by the Worker."""

import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from api.http import Request
from auth.jwt import JwksCache, JwtVerifier
from services.ci_releases import AUDIENCE, GITHUB_ISSUER
from test_agent_updates import FakeBucket
from test_api import call, human
from test_auth import FakeFetcher, jwk, sign
from test_commands import clock, make_app  # noqa: F401

GH_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
REPO = "avltree9798/hachiman"
WF = ".github/workflows/release-macos-agent.yml"


def gh_token(version="1.2.0", **over):
    now = int(time.time())
    ref = over.pop("ref", f"refs/tags/agent-v{version}")
    c = {"iss": GITHUB_ISSUER, "aud": AUDIENCE, "sub": f"repo:{REPO}:environment:release", "iat": now, "nbf": now - 1, "exp": now + 300,
         "repository": REPO, "environment": "release", "ref": ref, "job_workflow_ref": f"{REPO}/{WF}@{ref}", "event_name": "push",
         "run_id": "123", "sha": "abcdef1234567890"}
    c.update(over)
    return sign(c, key=GH_KEY, kid="gh1", header_extra={"x5t": "thumb"})


@pytest.fixture
def bucket():
    return FakeBucket()


@pytest.fixture
def app(d1, clock, bucket):
    v = JwtVerifier(issuer=GITHUB_ISSUER, audience=AUDIENCE, jwks=JwksCache("gh", FakeFetcher([jwk(GH_KEY, "gh1")])), extra_header=frozenset({"x5t"}))
    return make_app(d1, clock, release_store=bucket, ci_verifier=v, ci_repository=REPO)


async def put(app, kind, token, version="1.2.0", body=b""):
    return await app.handle(Request(method="PUT", path=f"/api/v1/device/ci/agent-releases/{version}/{kind}", query_string="",
                                    headers={"authorization": f"Bearer {token}", "content-type": "application/octet-stream"}, body=body))


async def test_release_workflow_uploads_archive_then_manifest(app, bucket):
    r = await put(app, "archive", gh_token())
    assert r.status == 201 and r.upload == {"key": "agent/hachiman-agent-1.2.0.tar.gz", "max_bytes": 100 << 20}
    bucket.objects["agent/hachiman-agent-1.2.0.tar.gz"] = 3000  # what the Worker entry stores
    manifest = json.dumps({"version": "1.2.0", "sha256": "ab" * 32, "size": 3000, "commit": "abc"}).encode()
    r = await put(app, "manifest", gh_token(), body=manifest)
    assert r.status == 201 and r.upload["bytes"] == manifest and r.upload["key"] == "agent/hachiman-agent-1.2.0.json"
    st, audit, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    assert {"agent_release.upload_archive", "agent_release.upload_manifest"} <= {a["action"] for a in audit["items"]}


@pytest.mark.parametrize("over,status", [
    ({"repository": "someone/fork"}, 403),
    ({"environment": "dev"}, 403),
    ({"ref": "refs/tags/agent-v9.9.9"}, 403),  # a tag for another version
    ({"ref": "refs/heads/feature"}, 403),
    ({"job_workflow_ref": f"{REPO}/.github/workflows/ci.yml@refs/tags/agent-v1.2.0"}, 403),  # another workflow
    ({"aud": "something-else"}, 401),
    ({"iss": "https://evil.example"}, 401),
    ({"exp": 1}, 401),
])
async def test_only_this_repos_release_workflow_may_upload(app, over, status):
    r = await put(app, "archive", gh_token(**over))
    assert r.status == status and r.upload is None


async def test_forged_and_missing_tokens(app):
    forged = sign({"iss": GITHUB_ISSUER, "aud": AUDIENCE}, key=rsa.generate_private_key(public_exponent=65537, key_size=2048), kid="gh1")
    assert (await put(app, "archive", forged)).status == 401
    r = await app.handle(Request(method="PUT", path="/api/v1/device/ci/agent-releases/1.2.0/archive", query_string="", headers={}, body=b""))
    assert r.status == 401


async def test_manual_run_on_main_is_allowed(app):
    t = gh_token(ref="refs/heads/main", event_name="workflow_dispatch")
    assert (await put(app, "archive", t)).status == 201
    assert (await put(app, "archive", gh_token(ref="refs/heads/main", event_name="push"))).status == 403


async def test_releases_are_immutable_and_manifests_checked(app, bucket):
    bucket.put("1.2.0", size=3000)
    assert (await put(app, "archive", gh_token())).status == 409
    bucket.objects = {"agent/hachiman-agent-1.3.0.tar.gz": 10}
    bad = [b"not json", json.dumps({"version": "1.4.0", "sha256": "ab" * 32, "size": 10}).encode(),
           json.dumps({"version": "1.3.0", "sha256": "zz", "size": 10}).encode()]
    for body in bad:
        assert (await put(app, "manifest", gh_token("1.3.0"), version="1.3.0", body=body)).status == 422, body
    wrong_size = json.dumps({"version": "1.3.0", "sha256": "ab" * 32, "size": 11}).encode()
    assert (await put(app, "manifest", gh_token("1.3.0"), version="1.3.0", body=wrong_size)).status == 409


async def test_unconfigured_fails_closed(d1, clock):
    app = make_app(d1, clock)
    assert (await put(app, "archive", gh_token())).status == 503

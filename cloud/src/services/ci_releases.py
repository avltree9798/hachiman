"""Uploads from the release workflow (GitHub Actions) into the R2 release bucket.

No Cloudflare credential lives in GitHub. The workflow asks GitHub for a
short-lived OIDC token (audience "hachiman-releases"); the Worker verifies it
against GitHub's published keys and accepts it only from this repository's
release workflow, in the "release" environment, for the tag naming this exact
version (or a manual run on main). Uploads are immutable. The route lives under
/api/v1/device/ (which bypasses Cloudflare Access) and is authenticated here.

Even a forged upload couldn't reach a Mac unregistered, and a registered one is
still installed only if its binaries carry this team's code signature.
"""

from __future__ import annotations

import json
import re
from typing import Any

from auth.jwt import JwtError
from common import ApiError, Clock, unauthenticated
from db import Database
from repositories import audit
from services.agent_updates import MAX_BYTES, archive_key, manifest_key, parse_version, validate_update_params

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_JWKS = GITHUB_ISSUER + "/.well-known/jwks"
AUDIENCE = "hachiman-releases"
WORKFLOW = ".github/workflows/release-macos-agent.yml"
MAX_MANIFEST = 4096
REPO_RE = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}\Z")


def check_claims(claims: dict[str, Any], *, repository: str, version: str) -> None:
    ref = claims.get("ref")
    ok_ref = ref == f"refs/tags/agent-v{version}" or (ref == "refs/heads/main" and claims.get("event_name") == "workflow_dispatch")
    if (claims.get("repository") != repository or claims.get("environment") != "release" or not ok_ref
            or claims.get("job_workflow_ref") != f"{repository}/{WORKFLOW}@{ref}"):
        raise ApiError(403, "not_release_workflow", "only this repository's release workflow may upload releases")


class CiReleaseService:
    def __init__(self, db: Database, clock: Clock, *, verifier: Any, repository: str | None, store: Any) -> None:
        self.db, self.clock, self.verifier, self.repository, self.store = db, clock, verifier, repository, store

    async def authorize(self, headers: dict[str, str], version: str) -> dict[str, Any]:
        if self.verifier is None or not self.repository or not REPO_RE.match(self.repository) or self.store is None:
            raise ApiError(503, "ci_uploads_not_configured", "release uploads aren't configured (CI_REPOSITORY, RELEASES)")
        if parse_version(version) is None:
            raise ApiError(404, "not_found", "not found")
        auth = headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            raise unauthenticated()
        try:
            claims = await self.verifier.verify(auth[7:])
        except JwtError:
            raise unauthenticated() from None
        check_claims(claims, repository=self.repository, version=version)
        return claims

    async def target(self, headers: dict[str, str], version: str, kind: str, body: bytes, *, request_id: str) -> dict[str, Any]:
        """Authorises one upload and returns where the Worker should store it."""
        claims = await self.authorize(headers, version)
        key = archive_key(version) if kind == "archive" else manifest_key(version)
        if await self.store.size(key) is not None:
            raise ApiError(409, "release_exists", "this version is already uploaded; releases are immutable")
        out: dict[str, Any] = {"key": key, "max_bytes": MAX_BYTES}
        if kind == "manifest":
            if len(body) > MAX_MANIFEST:
                raise ApiError(413, "too_large", "manifest too large")
            try:
                m = json.loads(body)
            except ValueError:
                raise ApiError(422, "schema_error", "manifest must be JSON") from None
            if not isinstance(m, dict) or m.get("version") != version:
                raise ApiError(422, "schema_error", "manifest version doesn't match")
            validate_update_params({k: m.get(k) for k in ("version", "sha256", "size")})
            if await self.store.size(archive_key(version)) != m["size"]:
                raise ApiError(409, "release_size_mismatch", "upload the archive first; its size must match the manifest")
            out["bytes"] = body
        await audit.record(self.db, actor_type="system", actor_id="github-actions", action=f"agent_release.upload_{kind}",
                           target_id=None, outcome="success", request_id=request_id, created_at=self.clock.now(),
                           detail=f"{version} run={str(claims.get('run_id', ''))[:20]} sha={str(claims.get('sha', ''))[:12]}")
        return out

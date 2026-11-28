"""Enrolled-deployment signed policy channel (UPD-001..005, REQ-CLD-014).

The server holds no signing keys. It accepts only externally signed history
that verifies against the pinned deployment root keys, using the same verifier
the endpoints use. It stores permanent manifest and epoch-transition history
and serves it to devices in bounded pages. Devices verify everything again;
the server is not a trust anchor.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from common import ApiError, Clock, new_id, schema_error
from db import ConstraintViolation, Database
from repositories import audit
from services.policy_chain import (
    MAX_BUNDLE_BYTES,
    ChainError,
    ChainState,
    activate,
    apply_record,
    parse_envelope,
)

PAGE = 50
MAX_RECORDS = 100
CHANNEL = "deployment"


def _b64(value: Any, name: str, limit: int) -> bytes:
    if not isinstance(value, str) or len(value) > limit * 4 // 3 + 8:
        raise schema_error(f"{name} must be base64")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise schema_error(f"{name} must be base64") from None


def _nonneg(params: dict[str, Any], key: str) -> int:
    raw = params.get(key, "0")
    if not isinstance(raw, str) or not raw.isdigit() or len(raw) > 10:
        raise ApiError(400, "invalid_parameter", f"{key} must be a non-negative integer")
    return int(raw)


class PolicyService:
    def __init__(self, db: Database, clock: Clock, *, scope: str, root_keys: dict[str, str]) -> None:
        if not root_keys:
            raise ValueError("deployment root keys must be configured")
        self.db = db
        self.clock = clock
        self.scope = scope
        self.root_keys = dict(root_keys)

    async def _current_state(self) -> ChainState:
        state = ChainState.initial(channel=CHANNEL, scope=self.scope, root_public_keys=self.root_keys)
        transitions = await self.db.table("policy_epoch_transitions").where("scope", self.scope).order_by("epoch", "asc").limit(1000).get()
        for t in transitions:
            state = apply_record(state, t["envelope"].encode())
        head = (
            await self.db.table("policies")
            .where("scope", self.scope)
            .where("epoch", state.epoch)
            .order_by("version", "desc")
            .first()
        )
        if head is not None:
            # Re-verify the stored head against the stored key state.
            state = _apply_head(state, head)
        return state

    async def register(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {"records", "content_b64"}:
            raise schema_error("body must contain records and content_b64")
        records = body["records"]
        if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
            raise schema_error(f"records must hold 1..{MAX_RECORDS} envelopes")
        envelopes = [_b64(r, "record", 64 * 1024) for r in records]
        content = _b64(body["content_b64"], "content_b64", MAX_BUNDLE_BYTES)
        if not content:
            raise schema_error("content_b64 must not be empty")

        try:
            state = await self._current_state()
        except ChainError:
            # Stored, previously verified history no longer verifies: tampering or corruption.
            raise ApiError(500, "policy_store_integrity", "stored policy history failed verification") from None
        start = (state.epoch, state.sequence)
        new_transitions: list[tuple[ChainState, bytes]] = []
        new_manifests: list[tuple[ChainState, bytes, dict[str, Any]]] = []
        try:
            for env in envelopes:
                before = state
                state = apply_record(state, env)
                if state == before:
                    continue  # idempotent replay of already-registered history
                _, _, _, payload = parse_envelope(env)
                if payload["type"] == "hachiman.epoch_transition.v1":
                    new_transitions.append((state, env))
                else:
                    new_manifests.append((state, env, payload))
            if (state.epoch, state.sequence) == start or not new_manifests:
                raise ApiError(409, "no_new_head", "no new manifest to register")
            activate(state, new_manifests[-1][1], content, now=self.clock.now()[:19] + "Z", agent_version="999999.0.0")
        except ChainError as exc:
            raise ApiError(422, "policy_verification_failed", exc.code) from None

        now = self.clock.now()
        try:
            async with self.db.atomic():
                for st, env in new_transitions:
                    _, _, _, p = parse_envelope(env)
                    await self.db.insert(
                        "policy_epoch_transitions",
                        {
                            "scope": self.scope,
                            "epoch": st.epoch,
                            "envelope": env.decode(),
                            "digest": st.transition_digest,
                            "initial_manifest_digest": p["initial_manifest_digest"],
                            "created_at": now,
                        },
                    )
                for i, (st, env, p) in enumerate(new_manifests):
                    is_head = i == len(new_manifests) - 1
                    await self.db.insert(
                        "policies",
                        {
                            "id": new_id(),
                            "scope": self.scope,
                            "epoch": st.epoch,
                            "version": st.sequence,
                            "manifest_json": env.decode(),
                            "signature": json.loads(env)["signature"],
                            "digest": st.digest,
                            "predecessor_digest": p["predecessor_digest"],
                            "content_b64": base64.b64encode(content).decode() if is_head else "",
                            "created_at": now,
                            "state": "published",
                        },
                    )
                await audit.record(
                    self.db, actor_type="human", actor_id=actor_id, action="policy.register", target_id=state.digest,
                    outcome="success", request_id=request_id, created_at=now,
                    detail=f"epoch={state.epoch} sequence={state.sequence}",
                )
        except ConstraintViolation:
            raise ApiError(409, "conflict", "concurrent policy registration; retry") from None
        return {"epoch": state.epoch, "sequence": state.sequence, "digest": state.digest}

    async def list_policies(self) -> dict[str, Any]:
        rows = list(
            await self.db.table("policies")
            .select("epoch", "version", "digest", "predecessor_digest", "state", "created_at")
            .where("scope", self.scope)
            .order_by("epoch", "desc")
            .order_by("version", "desc")
            .limit(100)
            .get()
        )
        return {"scope": self.scope, "items": rows}

    async def device_fetch(self, params: dict[str, Any], *, if_none_match: str | None = None) -> dict[str, Any] | None:
        if set(params) - {"after_epoch", "after_sequence"}:
            raise ApiError(400, "invalid_parameter", "unsupported parameter")
        after_epoch = _nonneg(params, "after_epoch")
        after_seq = _nonneg(params, "after_sequence")
        head = await self.db.table("policies").where("scope", self.scope).order_by("epoch", "desc").order_by("version", "desc").first()
        if head is None:
            return {"etag": None, "transitions": [], "manifests": [], "complete": True}
        etag = f'"{head["digest"]}"'
        at_head = (after_epoch, after_seq) == (head["epoch"], head["version"])
        if if_none_match == etag and at_head:
            return None  # 304
        transitions = list(
            await self.db.table("policy_epoch_transitions")
            .select("epoch", "envelope")
            .where("scope", self.scope)
            .where("epoch", ">", after_epoch)
            .order_by("epoch", "asc")
            .limit(16)
            .get()
        )
        manifests: list[dict[str, Any]] = []
        epoch = max(after_epoch, 1)
        seq = after_seq if epoch == after_epoch else 0
        while len(manifests) < PAGE and epoch <= head["epoch"]:
            rows = list(
                await self.db.table("policies")
                .select("epoch", "version", "manifest_json")
                .where("scope", self.scope)
                .where("epoch", epoch)
                .where("version", ">", seq)
                .order_by("version", "asc")
                .limit(PAGE - len(manifests))
                .get()
            )
            manifests.extend(rows)
            if len(manifests) >= PAGE:
                break
            epoch, seq = epoch + 1, 0
        complete = bool(manifests) and (manifests[-1]["epoch"], manifests[-1]["version"]) == (head["epoch"], head["version"])
        out: dict[str, Any] = {
            "etag": etag,
            "transitions": [base64.b64encode(t["envelope"].encode()).decode() for t in transitions],
            "manifests": [base64.b64encode(m["manifest_json"].encode()).decode() for m in manifests],
            "complete": complete or at_head,
        }
        if complete:
            out["content_b64"] = head["content_b64"]
        return out


def _apply_head(state: ChainState, head: dict[str, Any]) -> ChainState:
    """Fast-forward to the stored head without replaying every manifest.

    Stored rows were verified at registration. The head's signature is checked
    again here against the current epoch key, and its sequence and digest
    become the high-water mark.
    """
    from dataclasses import replace

    from services.policy_chain import _verify  # same primitive the chain uses

    key_id, data, sig, payload = parse_envelope(head["manifest_json"].encode())
    if key_id != state.key_id or payload.get("epoch") != state.epoch:
        raise ChainError("wrong_key")
    _verify(state.public_key, data, sig)
    import hashlib

    digest = hashlib.sha256(data).hexdigest()
    if digest != head["digest"] or payload.get("sequence") != head["version"]:
        raise ChainError("conflict")  # stored row disagrees with its signed bytes
    return replace(state, sequence=head["version"], digest=digest)

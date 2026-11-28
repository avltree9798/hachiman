"""Bounded fleet correlation over already-generated, redacted alerts (REQ-CLD-021/022).

Runs from the scheduled handler, never on the ingestion path. It works through
alerts in (cloud_created_at, id) order from a durable cursor. Per alert it runs
one indexed, bounded candidate query. Incidents are upserted idempotently: the
incident ID is derived from a deterministic fingerprint, membership is unique,
and only Pyloquent query builders are used.
"""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any

from common import Clock, fmt, parse_time, sha256_hex
from correlation.evaluator import evaluate_predicate
from db import Database
from services.alerts import decode_cursor, encode_cursor

JOB = "fleet_correlation"
MAX_CANDIDATES = 25
INCIDENT_NS = uuid.UUID("6f1c102b-8a3e-4c35-9d1a-2c5b8e0a4f11")
FIELD_COLUMNS = {
    "alert.ioc": "ioc",
    "alert.rule_id": "rule_id",
    "alert.platform": "platform",
    "alert.severity": "reported_severity",
    "alert.confidence": "confidence",
    "alert.device_id": "device_id",
}
ALERT_COLUMNS = ["id", "device_id", "platform", "rule_id", "reported_severity", "confidence", "ioc", "cloud_created_at"]
EXPLANATION = (
    "{n} distinct enrolled devices reported alerts sharing {key} within {hours} h. "
    "Co-occurrence is not proof of cross-device infection; review each device's local evidence."
)


def load_fleet_rules() -> list[dict[str, Any]]:
    from correlation.fleet_rules_data import CANONICAL_JSON

    return list(json.loads(CANONICAL_JSON)["rules"])


def _view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "alert": {
            "rule_id": row["rule_id"],
            "severity": row["reported_severity"],
            "confidence": row["confidence"],
            "platform": row["platform"],
            "ioc": row["ioc"],
            "device_id": row["device_id"],
        }
    }


class FleetCorrelator:
    def __init__(self, db: Database, clock: Clock, rules: list[dict[str, Any]]) -> None:
        for r in rules:
            if r.get("scope") != "fleet" or any(f not in FIELD_COLUMNS for f in r["fleet"]["group_by"]):
                raise ValueError(f"unsupported fleet rule {r.get('id')}")
        self.db = db
        self.clock = clock
        self.rules = rules

    async def _cursor(self) -> str | None:
        row = await self.db.table("job_cursors").where("job", JOB).first()
        return row["cursor"] if row else None

    async def _save_cursor(self, cursor: str) -> None:
        await self.db.table("job_cursors").upsert(
            [{"job": JOB, "cursor": cursor, "updated_at": self.clock.now(), "last_error": None}], "job"
        )

    async def run(self, *, max_alerts: int = 200) -> dict[str, int]:
        cursor = await self._cursor()
        q = self.db.table("alerts").select(*ALERT_COLUMNS)
        if cursor:
            t, cid = decode_cursor(cursor)
            q = q.where(lambda w: w.where("cloud_created_at", ">", t).or_where(lambda x: x.where("cloud_created_at", t).where("id", ">", cid)))
        page = list(await q.order_by("cloud_created_at", "asc").order_by("id", "asc").limit(max_alerts).get())
        touched = 0
        for row in page:
            for rule in self.rules:
                if await self._evaluate(rule, row):
                    touched += 1
        if page:
            await self._save_cursor(encode_cursor(page[-1]["cloud_created_at"], page[-1]["id"]))
        return {"processed": len(page), "incidents_touched": touched}

    async def _evaluate(self, rule: dict[str, Any], row: dict[str, Any]) -> bool:
        fleet = rule["fleet"]
        if evaluate_predicate(fleet["match"], _view(row)) is not True:
            return False
        keys = {}
        for f in fleet["group_by"]:
            value = row[FIELD_COLUMNS[f]]
            if value is None:
                return False  # unknown key: no correlation, never a guess
            keys[f] = value
        created = parse_time(row["cloud_created_at"])
        assert created is not None
        lower = fmt(created - timedelta(seconds=fleet["window_seconds"]))
        q = self.db.table("alerts").select(*ALERT_COLUMNS)
        for f, v in keys.items():
            q = q.where(FIELD_COLUMNS[f], v)
        candidates = list(
            await q.where("cloud_created_at", ">=", lower)
            .where("cloud_created_at", "<=", row["cloud_created_at"])
            .order_by("cloud_created_at", "asc")
            .order_by("id", "asc")
            .limit(MAX_CANDIDATES)
            .get()
        )
        matching = [c for c in candidates if evaluate_predicate(fleet["match"], _view(c)) is True]
        devices = {c["device_id"] for c in matching}
        if len(devices) < fleet["min_devices"]:
            return False
        await self._upsert_incident(rule, keys, matching, len(devices))
        return True

    async def _upsert_incident(self, rule, keys, members, n_devices) -> None:
        fleet = rule["fleet"]
        first = members[0]["cloud_created_at"]
        last = members[-1]["cloud_created_at"]
        first_dt = parse_time(first)
        assert first_dt is not None
        bucket = int(first_dt.timestamp()) // fleet["window_seconds"]
        fingerprint = sha256_hex(
            json.dumps([rule["id"], rule["version"], sorted(keys.items()), bucket], separators=(",", ":"))
        )
        incident_id = str(uuid.uuid5(INCIDENT_NS, fingerprint))
        key_label = ", ".join(f"{k}={v}" for k, v in sorted(keys.items()))
        explanation = EXPLANATION.format(n=n_devices, key=key_label[:200], hours=fleet["window_seconds"] // 3600)
        platforms = ",".join(sorted({m["platform"] for m in members}))
        now = self.clock.now()
        async with self.db.atomic():
            await self.db.table("incidents").insert_or_ignore(
                {
                    "id": incident_id,
                    "fingerprint": fingerprint,
                    "correlation_rule_id": rule["id"],
                    "correlation_rule_version": rule["version"],
                    "first_seen_at": first,
                    "last_seen_at": last,
                    "severity": rule["severity"],
                    "status": "open",
                    "version": 1,
                    "summary": rule["title"][:512],
                    "explanation": explanation[:1024],
                    "confidence": rule["confidence"],
                    "platforms": platforms,
                    "created_at": now,
                }
            )
            await self.db.table("incidents").where("id", incident_id).where("last_seen_at", "<", last).update(
                {"last_seen_at": last, "explanation": explanation[:1024], "platforms": platforms}
            )
            await self.db.table("incidents").where("id", incident_id).where("first_seen_at", ">", first).update({"first_seen_at": first})
            for m in members:
                await self.db.table("incident_alerts").insert_or_ignore(
                    {"incident_id": incident_id, "alert_id": m["id"], "device_id": m["device_id"], "created_at": now}
                )

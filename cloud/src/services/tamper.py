"""Console-side tamper signals (TAMPER-002: an active agent stopped reporting)."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any

from common import Clock, fmt
from db import Database

SILENCE = timedelta(hours=2)
NAMESPACE = uuid.UUID("2b6e5e1a-7f3d-4c8e-9a1b-5d4c3b2a1f0e")
BATCH = 40  # bounded per cron tick (D1 free plan: 50 statements per invocation)


class SilentAgentSweep:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    async def run(self) -> dict[str, Any]:
        now = self.clock.now_dt()
        cutoff = fmt(now - SILENCE)
        rows = list(await self.db.table("devices").select("id", "platform", "group_id", "last_seen_at").where("status", "active")
                    .where_not_null("last_seen_at").where("last_seen_at", "<", cutoff).order_by("last_seen_at").limit(BATCH).get())
        raised = 0
        for d in rows:
            # One alert per silence: the ID is derived from the device and the last report it sent.
            alert_id = str(uuid.uuid5(NAMESPACE, f"{d['id']}:{d['last_seen_at']}"))
            stamp = fmt(now)
            # Checked first: pyloquent's insert_or_ignore returns True even when the row was ignored.
            if await self.db.table("alerts").select("id").where("id", alert_id).first() is not None:
                continue
            await self.db.table("alerts").insert_or_ignore({
                "id": alert_id, "device_id": d["id"], "platform": d["platform"], "group_id": d.get("group_id"), "rule_id": "TAMPER-002",
                "rule_version": 1, "reported_severity": "medium", "confidence": "medium", "first_seen_at": d["last_seen_at"],
                "last_seen_at": stamp, "count": 1, "status": "open", "status_reason": None, "version": 1,
                "summary": "Hachiman agent stopped reporting",
                "evidence_json": json.dumps({"last_report_at": d["last_seen_at"], "scope": "console_observation"}, sort_keys=True),
                "ioc": None, "target_sha256": None, "source_revision": 1, "cloud_created_at": stamp, "cloud_created_day": stamp[:10],
                "updated_at": stamp,
            })
            raised += 1
        return {"checked": len(rows), "raised": raised}

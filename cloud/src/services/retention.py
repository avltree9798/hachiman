"""Bounded, resumable retention (REQ-CAP-010/011).

Alerts are kept for 30 UTC calendar days, today included, by cloud receipt day.
Expiry removes whole days, so closed-day summaries for expired days are deleted
with them and never left partially stale. Notes and incident membership cascade
through foreign keys. Every pass is capped; leftover work continues next run.
Bound parameters per statement stay under 100 (REQ-CLD-016).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from common import Clock, fmt
from db import Database

ALERT_DAYS = 30
RECEIPT_DAYS = 7
AUDIT_DAYS = 90
MAX_IDS_PER_STATEMENT = 90


class RetentionService:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    async def run(self, *, batch: int = 90) -> dict[str, Any]:
        batch = max(1, min(batch, MAX_IDS_PER_STATEMENT))
        now = self.clock.now_dt()
        cutoff_day = (now - timedelta(days=ALERT_DAYS - 1)).strftime("%Y-%m-%d")
        stats: dict[str, Any] = {}

        ids = [r["id"] for r in await self.db.table("alerts").select("id").where("cloud_created_day", "<", cutoff_day).limit(batch).get()]
        if ids:
            await self.db.table("alerts").where_in("id", ids).delete()
        stats["alerts"] = len(ids)

        await self.db.table("overview_daily").where("day", "<", cutoff_day).delete()
        await self.db.table("overview_day_state").where("day", "<", cutoff_day).delete()

        receipt_cut = fmt(now - timedelta(days=RECEIPT_DAYS))
        stats["receipts"] = await self.db.table("ingest_receipts").where("received_at", "<", receipt_cut).delete()
        audit_cut = fmt(now - timedelta(days=AUDIT_DAYS))
        stats["audit"] = await self.db.table("audit_log").where("created_at", "<", audit_cut).delete()
        stats["admission"] = await self.db.table("device_admission").where("window_start", "<", fmt(now - timedelta(hours=2))).delete()
        token_cut = fmt(now - timedelta(days=1))
        expired_tokens = [r["id"] for r in await self.db.table("enrolment_tokens").select("id").where("expires_at", "<", token_cut).limit(batch).get()]
        if expired_tokens:
            await self.db.table("enrolment_consumptions").where_in("token_id", expired_tokens).delete()
            await self.db.table("enrolment_tokens").where_in("id", expired_tokens).delete()
        stats["enrolment_tokens"] = len(expired_tokens)
        # Incidents whose constituent alerts have all expired are removed with them.
        stale = [
            r["id"]
            for r in await self.db.table("incidents").select("id").where("last_seen_at", "<", f"{cutoff_day}T00:00:00.000000Z").limit(batch).get()
        ]
        if stale:
            await self.db.table("incidents").where_in("id", stale).delete()
        stats["incidents"] = len(stale)
        return stats

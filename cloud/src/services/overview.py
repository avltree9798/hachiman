"""Bounded overview and closed-UTC-day summaries (REQ-CAP-005..008).

History: at most 29 closed days × 2 platforms × 5 severities = 290 rows from
`overview_daily`, plus 29 state rows. Today and unresolved counts are live
indexed reads with hard caps; past the cap they report a labelled lower bound.
Refresh requests never scan history.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from common import Clock, fmt, parse_time
from db import Database
from services.ingestion import derive_status

HISTORY_DAYS = 29
ROLLUP_PAGE = 500
ROLLUP_MAX_ROWS = 20_000


def _day(dt) -> str:
    return dt.strftime("%Y-%m-%d")


class OverviewService:
    def __init__(self, db: Database, clock: Clock, *, today_cap: int = 500, unresolved_cap: int = 300, device_cap: int = 100) -> None:
        self.db = db
        self.clock = clock
        self.today_cap = today_cap
        self.unresolved_cap = unresolved_cap
        self.device_cap = device_cap

    def _closed_days(self) -> list[str]:
        today = self.clock.now_dt()
        return [_day(today - timedelta(days=i)) for i in range(HISTORY_DAYS, 0, -1)]

    @staticmethod
    def _bounded(count: int, cap: int) -> dict[str, Any]:
        exact = count <= cap
        shown = min(count, cap)
        return {"count": shown, "exact": exact, "label": str(shown) if exact else f"{cap}+"}

    async def overview(self) -> dict[str, Any]:
        days = self._closed_days()
        today = _day(self.clock.now_dt())
        summaries = list(
            await self.db.table("overview_daily")
            .select("day", "platform", "reported_severity", "alert_count")
            .where("day", ">=", days[0])
            .where("day", "<", today)
            .limit(HISTORY_DAYS * 10)
            .get()
        )
        states = {
            r["day"]: r
            for r in await self.db.table("overview_day_state")
            .select("day", "completed_at", "dirty")
            .where("day", ">=", days[0])
            .where("day", "<", today)
            .limit(HISTORY_DAYS)
            .get()
        }
        history = []
        for d in days:
            st = states.get(d)
            complete = st is not None and st["completed_at"] is not None and not st["dirty"]
            entry: dict[str, Any] = {"day": d, "state": "complete" if complete else "pending"}
            if complete:
                entry["counts"] = [
                    {"platform": r["platform"], "severity": r["reported_severity"], "count": r["alert_count"]}
                    for r in summaries
                    if r["day"] == d
                ]
            history.append(entry)

        today_rows = list(
            await self.db.table("alerts")
            .select("platform", "reported_severity")
            .where("cloud_created_day", today)
            .limit(self.today_cap + 1)
            .get()
        )
        today_block = self._bounded(len(today_rows), self.today_cap)
        by_sev = Counter(r["reported_severity"] for r in today_rows[: self.today_cap])
        today_block["by_severity"] = dict(by_sev)
        today_block["by_platform"] = dict(Counter(r["platform"] for r in today_rows[: self.today_cap]))

        unresolved = list(
            await self.db.table("alerts").select("id").where_in("status", ["open", "acknowledged"]).limit(self.unresolved_cap + 1).get()
        )

        devices = list(
            await self.db.table("devices")
            .select("id", "platform", "status", "last_seen_at", "fda_valid_until", "protection_status", "protection_reason")
            .where("status", "active")
            .limit(self.device_cap + 1)
            .get()
        )
        now = self.clock.now()
        statuses = [derive_status(d, now=now) for d in devices[: self.device_cap]]
        return {
            "generated_at": now,
            "history": history,
            "history_basis": "unique alerts by cloud receipt UTC day and originally reported severity",
            "today": {"day": today, **today_block},
            "unresolved": self._bounded(len(unresolved), self.unresolved_cap),
            "devices": {
                "exact": len(devices) <= self.device_cap,
                "live": sum(1 for s in statuses if s["liveness"] == "live"),
                "stale": sum(1 for s in statuses if s["liveness"] in ("stale", "never")),
                "current_protected": sum(1 for s in statuses if s["current_protection"] == "protected"),
                "current_unknown": sum(1 for s in statuses if s["current_protection"] == "unknown"),
            },
        }

    async def mark_day_dirty(self, day: str) -> None:
        async with self.db.atomic():
            await self.db.table("overview_day_state").insert_or_ignore(
                {"day": day, "generation": 0, "completed_at": None, "dirty": True}
            )
            await self.db.table("overview_day_state").where("day", day).increment("generation", 1, {"dirty": True})

    async def _count_day(self, day: str) -> Counter | None:
        counts: Counter = Counter()
        last_id = ""
        seen = 0
        while True:
            rows = list(
                await self.db.table("alerts")
                .select("id", "platform", "reported_severity")
                .where("cloud_created_day", day)
                .where("id", ">", last_id)
                .order_by("id", "asc")
                .limit(ROLLUP_PAGE)
                .get()
            )
            for r in rows:
                counts[(r["platform"], r["reported_severity"])] += 1
            seen += len(rows)
            if len(rows) < ROLLUP_PAGE:
                return counts
            if seen >= ROLLUP_MAX_ROWS:
                return None  # over budget: leave pending, never publish partial totals
            last_id = rows[-1]["id"]

    async def rollup_closed_days(self, *, max_days: int = 3) -> list[str]:
        """Bounded scheduled job; idempotent. Returns days marked complete."""
        days = self._closed_days()
        states = {
            r["day"]: r
            for r in await self.db.table("overview_day_state").where("day", ">=", days[0]).limit(HISTORY_DAYS + 2).get()
        }
        todo = [d for d in days if d not in states or states[d]["dirty"] or states[d]["completed_at"] is None][:max_days]
        done = []
        for day in todo:
            if day not in states:
                await self.db.table("overview_day_state").insert_or_ignore(
                    {"day": day, "generation": 0, "completed_at": None, "dirty": True}
                )
            st = await self.db.table("overview_day_state").where("day", day).first()
            gen = st["generation"]
            counts = await self._count_day(day)
            if counts is None:
                continue
            now = self.clock.now()
            async with self.db.atomic():
                await self.db.table("overview_daily").where("day", day).delete()
                for (platform, sev), n in sorted(counts.items()):
                    await self.db.insert(
                        "overview_daily",
                        {"day": day, "platform": platform, "reported_severity": sev, "alert_count": n, "generation": gen + 1},
                    )
                # Compare-and-set: a concurrent dirty mark bumps generation, so this
                # matches nothing and the day stays pending for the next run.
                await (
                    self.db.table("overview_day_state")
                    .where("day", day)
                    .where("generation", gen)
                    .update({"generation": gen + 1, "completed_at": now, "dirty": False})
                )
            after = await self.db.table("overview_day_state").where("day", day).first()
            if after and after["completed_at"] and not after["dirty"]:
                done.append(day)
        return done


__all__ = ["OverviewService", "fmt", "parse_time"]

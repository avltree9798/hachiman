import pytest

from db import run_migrations
from support.fake_d1 import FakeD1

EXPECTED_TABLES = {
    "memberships",
    "devices",
    "enrolment_tokens",
    "device_credentials",
    "alerts",
    "incidents",
    "incident_alerts",
    "alert_notes",
    "policies",
    "policy_epoch_transitions",
    "overview_daily",
    "overview_day_state",
    "audit_log",
    "ingest_receipts",
    "device_admission",
    "job_cursors",
}


def tables(d1):
    rows = d1.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return {r[0] for r in rows}


def indexes(d1, table):
    return {r[1]: r[2] for r in d1.conn.execute(f"PRAGMA index_list('{table}')").fetchall()}  # name -> unique


async def test_migrations_create_schema_and_are_idempotent():
    d1 = FakeD1()
    ran = await run_migrations(d1)
    assert ran, "first run applies migrations"
    assert EXPECTED_TABLES <= tables(d1)
    assert "migrations" in tables(d1)  # Pyloquent-managed tracking table
    assert await run_migrations(d1) == []


async def test_unique_and_composite_constraints(d1):
    assert indexes(d1, "ingest_receipts")["ingest_receipts_device_id_message_id_unique"] == 1
    assert indexes(d1, "memberships")["memberships_oidc_subject_unique"] == 1
    assert indexes(d1, "device_credentials")["device_credentials_token_hash_unique"] == 1
    assert indexes(d1, "enrolment_tokens")["enrolment_tokens_token_hash_unique"] == 1
    assert indexes(d1, "policies")["policies_scope_epoch_version_unique"] == 1
    assert indexes(d1, "incident_alerts")["incident_alerts_incident_id_alert_id_unique"] == 1
    assert indexes(d1, "overview_daily")["overview_daily_day_platform_reported_severity_unique"] == 1
    idx = indexes(d1, "alerts")
    for name in [
        "alerts_cloud_created_at_platform_reported_severity_index",
        "alerts_status_cloud_created_at_index",
        "alerts_device_id_cloud_created_at_index",
        "alerts_status_reported_severity_cloud_created_at_index",
    ]:
        assert name in idx


def test_required_columns_are_not_null(d1):
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError):
        d1.conn.execute("INSERT INTO memberships (id, oidc_subject, role, enabled, created_at) VALUES ('m', NULL, 'admin', 1, 'x')")
    cols = {r[1]: r[3] for r in d1.conn.execute("PRAGMA table_info('alerts')").fetchall()}  # name -> notnull
    for c in ["id", "device_id", "platform", "rule_id", "reported_severity", "count", "status", "source_revision", "cloud_created_at"]:
        assert cols[c] == 1, c


def test_foreign_keys_enforced(d1):
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError):
        d1.conn.execute(
            "INSERT INTO device_credentials (id, device_id, token_hash, expires_at, created_at) VALUES ('c','nope','h','x','x')"
        )

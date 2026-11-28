import json
import re
from pathlib import Path

from api.app import ROUTES
from services.ingestion import validate_alert

CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"


def test_schemas_are_valid_json():
    for p in CONTRACTS.glob("*.schema.json"):
        assert json.loads(p.read_text())["$schema"].startswith("https://json-schema.org/")


def test_openapi_paths_match_router_exactly():
    text = (CONTRACTS / "openapi-v1.yaml").read_text()
    documented = set()
    current = None
    for line in text.splitlines():
        if m := re.match(r"^  (/\S*):$", line):
            current = m.group(1)
        elif current and (m := re.match(r"^    (get|post|patch|put|delete):$", line)):
            documented.add((m.group(1).upper(), current))
    routed = set()
    for r in ROUTES:
        path = re.sub(r"\(\?P<(\w+)>[^)]*\)", r"{\1}", r.pattern.pattern.removeprefix("^/api/v1").removesuffix("$"))
        routed.add((r.method, path))
    assert documented == routed


def test_alert_schema_required_fields_match_server_validation():
    schema = json.loads((CONTRACTS / "alert-v1.schema.json").read_text())
    from services.ingestion import ALERT_OPTIONAL, ALERT_REQUIRED

    assert set(schema["required"]) == ALERT_REQUIRED
    assert set(schema["properties"]) == ALERT_REQUIRED | ALERT_OPTIONAL
    validate_alert({
        "alert_id": "6f1c102b-0000-4000-8000-000000000001", "rule_id": "EXEC-003", "rule_version": 1, "severity": "high",
        "confidence": "high", "first_seen_at": "2026-11-27T10:00:00.000000Z", "last_seen_at": "2026-11-27T10:00:00.000000Z",
        "count": 1, "summary": "s", "evidence": {}, "source_revision": 1,
    })

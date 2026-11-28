import json

import pytest

from hachiman_rules.golden import COMPILED, build_compiled, compiled_bytes, load_source, run_vector

SOURCE = load_source()
VECTORS = build_compiled(SOURCE)["vectors"]


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_reference_evaluator_matches_hand_authored_expectations(vector):
    assert run_vector(vector) == vector["expected"]


def test_compiled_artifact_is_up_to_date():
    assert COMPILED.exists(), "run scripts/compile_golden.py"
    assert COMPILED.read_bytes() == compiled_bytes(SOURCE), "compiled.json is stale; run scripts/compile_golden.py"


def test_compiled_artifact_parses():
    assert json.loads(COMPILED.read_bytes())["format_version"] == 1

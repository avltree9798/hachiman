#!/usr/bin/env python3
"""Regenerate rules/fixtures/golden/compiled.json from vectors.source.json."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rules" / "compiler"))

from hachiman_rules.golden import COMPILED, compiled_bytes, load_source  # noqa: E402

COMPILED.write_bytes(compiled_bytes(load_source()))
print(f"wrote {COMPILED}")

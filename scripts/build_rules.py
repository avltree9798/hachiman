#!/usr/bin/env python3
"""Compile the endpoint rule bundle and the cross-language golden artefacts.

Signing is a separate, approved release step (scripts/sign_policy.py); this
script only produces deterministic, unsigned canonical content.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rules" / "compiler"))

from hachiman_rules.golden import BUNDLE, CATALOG_COMPILED, COMPILED, bundle_bytes, catalog_bytes, compiled_bytes, load_source  # noqa: E402

BUNDLE.parent.mkdir(parents=True, exist_ok=True)
BUNDLE.write_bytes(bundle_bytes())
CATALOG_COMPILED.write_bytes(catalog_bytes())
COMPILED.write_bytes(compiled_bytes(load_source()))
print(f"wrote {BUNDLE}, {CATALOG_COMPILED}, {COMPILED}")

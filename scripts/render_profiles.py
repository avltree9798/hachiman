#!/usr/bin/env python3
"""Render the MDM profile templates with release values (REQ-EPT-018).

Usage: render_profiles.py TEAM_ID OUTPUT_DIR
Refuses to write output if any placeholder survives, or if TEAM_ID is not a
10-character Apple Team ID. Run only in the approved release pipeline.
"""

import re
import sys
import uuid
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "endpoint" / "Installer" / "profiles"


def render(template: str, team_id: str) -> str:
    if not re.fullmatch(r"[A-Z0-9]{10}", team_id):
        raise SystemExit("invalid Team ID")
    out = template.replace("__TEAM_ID__", team_id)
    out = out.replace("__PROFILE_UUID__", str(uuid.uuid4()).upper()).replace("__PAYLOAD_UUID__", str(uuid.uuid4()).upper())
    if "__" in re.sub(r"<!--.*?-->", "", out, flags=re.S):
        raise SystemExit("unrendered placeholder remains")
    return out


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    team, dest = sys.argv[1], Path(sys.argv[2])
    dest.mkdir(parents=True, exist_ok=True)
    for p in SRC.glob("*.mobileconfig"):
        (dest / p.name).write_text(render(p.read_text(), team))
        print(f"rendered {dest / p.name}")

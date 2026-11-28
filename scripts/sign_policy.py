#!/usr/bin/env python3
"""Offline signing for public and deployment update channels (UPD-001..004).

Private keys never touch CI logs, the repository or the Worker. Run this on
the controlled signing host only. Keys are base64-encoded 32-byte Ed25519
seeds in owner-only files. The public test-fixture seeds are refused.

  sign_policy.py manifest --key OP.key --key-id ID --channel C --scope S --epoch E --sequence N \
      [--predecessor HEX] --content bundle.json --days 30 --min-agent 1.0.0 --out manifest.env
  sign_policy.py transition --root-key ROOT.key --root-key-id RID --op-key OP.key --op-key-id ID \
      --channel C --scope S --previous-epoch P --epoch E --initial-digest HEX [--revoke ID ...] --out t.env
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cloud" / "src"))

from services.policy_chain import Signer, SignedRecord, make_manifest, make_transition  # noqa: E402

# SHA-256 of the public seeds used by fixtures and tests. These may never sign real content.
_TEST_SEED_FINGERPRINTS = {hashlib.sha256(bytes([b]) * 32).hexdigest() for b in [0x01, 0x02, 0x03, 0x04, 0x05, 0x11, 0x12, 0x13, 0x14, 0x21, 0x22, 0x41, 0x42, 0x66, 0x99]}


def load_signer(path: Path, key_id: str) -> Signer:
    st = os.stat(path)
    if stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != os.getuid():
        raise SystemExit(f"{path}: refusing key with loose permissions or a foreign owner (need 0600, owned by you)")
    seed = base64.b64decode(Path(path).read_text().strip(), validate=True)
    if len(seed) != 32:
        raise SystemExit(f"{path}: expected a 32-byte Ed25519 seed")
    if hashlib.sha256(seed).hexdigest() in _TEST_SEED_FINGERPRINTS:
        raise SystemExit(f"{path}: refusing to sign with a public test key")
    return Signer.from_seed(seed, key_id)


def sign_manifest(key: Path, key_id: str, *, channel: str, scope: str, epoch: int, sequence: int, predecessor: str | None,
                  content: bytes, days_valid: int, min_agent_version: str, now: str | None = None) -> SignedRecord:
    issued = datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if now else datetime.now(timezone.utc).replace(microsecond=0)
    if not 1 <= days_valid <= 400:
        raise SystemExit("validity must be 1..400 days")
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return make_manifest(load_signer(key, key_id), channel=channel, scope=scope, epoch=epoch, sequence=sequence,
                         predecessor_digest=predecessor, issued_at=issued.strftime(fmt),
                         expires_at=(issued + timedelta(days=days_valid)).strftime(fmt), min_agent_version=min_agent_version, content=content)


def sign_transition(root_key: Path, root_key_id: str, op_key: Path, op_key_id: str, *, channel: str, scope: str,
                    previous_epoch: int, epoch: int, revoked: list[str], initial_manifest_digest: str) -> SignedRecord:
    return make_transition(load_signer(root_key, root_key_id), channel=channel, scope=scope, previous_epoch=previous_epoch, epoch=epoch,
                           operational=load_signer(op_key, op_key_id), revoked_key_ids=revoked, initial_manifest_digest=initial_manifest_digest)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("manifest")
    for a in ("--key", "--key-id", "--channel", "--scope", "--content", "--min-agent", "--out"):
        m.add_argument(a, required=True)
    m.add_argument("--epoch", type=int, required=True)
    m.add_argument("--sequence", type=int, required=True)
    m.add_argument("--predecessor")
    m.add_argument("--days", type=int, default=30)
    t = sub.add_parser("transition")
    for a in ("--root-key", "--root-key-id", "--op-key", "--op-key-id", "--channel", "--scope", "--initial-digest", "--out"):
        t.add_argument(a, required=True)
    t.add_argument("--previous-epoch", type=int, required=True)
    t.add_argument("--epoch", type=int, required=True)
    t.add_argument("--revoke", action="append", default=[])
    args = ap.parse_args()
    if args.cmd == "manifest":
        rec = sign_manifest(Path(args.key), args.key_id, channel=args.channel, scope=args.scope, epoch=args.epoch, sequence=args.sequence,
                            predecessor=args.predecessor, content=Path(args.content).read_bytes(), days_valid=args.days, min_agent_version=args.min_agent)
    else:
        rec = sign_transition(Path(args.root_key), args.root_key_id, Path(args.op_key), args.op_key_id, channel=args.channel, scope=args.scope,
                              previous_epoch=args.previous_epoch, epoch=args.epoch, revoked=args.revoke, initial_manifest_digest=args.initial_digest)
    Path(args.out).write_bytes(rec.envelope)
    print(f"wrote {args.out} digest={rec.digest}")


if __name__ == "__main__":
    main()

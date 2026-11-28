import base64
import importlib.util
import json
import os
from pathlib import Path

import pytest

from services.policy_chain import ChainState, activate, apply_record

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("sign_policy", ROOT / "scripts" / "sign_policy.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def key_file(tmp_path, name, seed, mode=0o600):
    p = tmp_path / name
    p.write_text(base64.b64encode(seed).decode())
    os.chmod(p, mode)
    return p


def test_signs_genesis_and_manifest_that_verify(tmp_path):
    root = key_file(tmp_path, "root.key", b"\x51" * 32)
    op = key_file(tmp_path, "op.key", b"\x52" * 32)
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(b'{"format":"hachiman.rulebundle.v1","rules":[]}')
    m = tool.sign_manifest(op, "release-op-1", channel="public", scope="public", epoch=1, sequence=1, predecessor=None,
                           content=bundle.read_bytes(), days_valid=30, min_agent_version="1.0.0", now="2026-11-27T00:00:00Z")
    t = tool.sign_transition(root, "release-root-1", op, "release-op-1", channel="public", scope="public", previous_epoch=0,
                             epoch=1, revoked=[], initial_manifest_digest=m.digest)
    s = ChainState.initial(channel="public", scope="public", root_public_keys={"release-root-1": tool.load_signer(root, "release-root-1").public_b64})
    s = apply_record(apply_record(s, t.envelope), m.envelope)
    assert activate(s, m.envelope, bundle.read_bytes(), now="2026-11-28T00:00:00Z", agent_version="1.0.0")


def test_refuses_test_fixture_keys(tmp_path):
    k = key_file(tmp_path, "test.key", bytes([0x11]) * 32)
    with pytest.raises(SystemExit, match="test key"):
        tool.load_signer(k, "x")


def test_refuses_group_readable_key_files(tmp_path):
    k = key_file(tmp_path, "loose.key", b"\x53" * 32, mode=0o644)
    with pytest.raises(SystemExit, match="permissions"):
        tool.load_signer(k, "x")

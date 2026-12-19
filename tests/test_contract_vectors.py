"""Chạy bộ golden vectors trong Contract Pack v1 của ogk-server (tests/contract/policy-vectors.json).
Cách đọc kết quả mong đợi: accept / accept-then-ignore / reject-signature / reject-device."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app_blocker import AppBlocker  # noqa: E402
from domain_filter import DomainPolicyFilter, LockState  # noqa: E402
from policy import EffectivePolicy, PolicyRejected, verify_signed_policy  # noqa: E402

PACK = json.loads((Path(__file__).parent / "contract" / "policy-vectors.json").read_text(encoding="utf-8"))
KEY, DEVICE = PACK["public_key_b64"], PACK["agent_device_id"]


def envelope(v):
    return {"document": v["canonical_b64"], "signature": v["signature_b64"], "signing_key_id": PACK["signing_key_id"],
            "effective_revision": v["document"]["effective_revision"]}


@pytest.mark.parametrize("v", PACK["vectors"], ids=lambda v: v["name"])
def test_golden_vector(v):
    if v["expect"] == "accept":
        _, doc = verify_signed_policy(envelope(v), KEY, DEVICE, applied_revision=0)
        p = EffectivePolicy.from_document(doc, doc["effective_revision"])
        assert len(p.quota.schedule_slots) == 336 and p.policy_id
    elif v["expect"] == "accept-then-ignore":
        verify_signed_policy(envelope(v), KEY, DEVICE, applied_revision=0)
        with pytest.raises(PolicyRejected):
            verify_signed_policy(envelope(v), KEY, DEVICE, applied_revision=43)
    elif v["expect"] == "reject-signature":
        with pytest.raises(PolicyRejected, match="Chữ ký"):
            verify_signed_policy(envelope(v), KEY, DEVICE, applied_revision=0)
    elif v["expect"] == "reject-device":
        with pytest.raises(PolicyRejected, match="thiết bị"):
            verify_signed_policy(envelope(v), KEY, DEVICE, applied_revision=0)
    else:
        pytest.fail(f"Kết quả mong đợi lạ: {v['expect']}")


def _populated():
    v = next(x for x in PACK["vectors"] if x["name"] == "policy-populated-categories")
    _, doc = verify_signed_policy(envelope(v), KEY, DEVICE, applied_revision=0)
    return EffectivePolicy.from_document(doc, doc["effective_revision"])


def test_precedence_examples_from_protocol():
    """Các ví dụ trong agent-sync-protocol §5 (v1.4.0)."""
    f = DomainPolicyFilter(_populated())
    free, bedtime, locked = LockState(), LockState(schedule_or_quota=True), LockState(lock_command=True)
    assert f.evaluate("vn.example-game.example", free).action == "allow"       # ALLOW_RULE thắng CATEGORY_BLOCK
    assert f.evaluate("www.vn.example-game.example", free).action == "block"   # luật không kèm tên miền con
    assert f.evaluate("ads.example.com", free).action == "allow"               # ALLOW_RULE thắng BLOCK_RULE
    assert f.evaluate("play.example", free).action == "block"                  # nhóm GAMING bị chặn
    assert f.evaluate("learn.example", free).action == "allow"                 # nhóm EDUCATION cho phép
    assert f.evaluate("khong-co-trong-nhom.net", free).action == "block"       # UNCLASSIFIED bị chặn
    assert f.evaluate("vn.example-game.example", bedtime).action == "block"    # SCHEDULE_OR_QUOTA thắng ALLOW_RULE
    assert f.evaluate("vn.example-game.example", locked).rule == "LOCK_COMMAND"
    for st in (free, bedtime, locked):
        assert f.evaluate("a.emergency.example", st).action == "allow"         # miễn chặn luôn thắng


def test_application_rule_from_vector():
    b = AppBlocker(_populated())
    assert b.evaluate("game.exe", None).action == "block"
    assert b.evaluate("notepad.exe", None).action == "allow"
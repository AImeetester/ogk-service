"""Xác minh và đọc chính sách đã ký từ server (F4: chính sách có phiên bản và chữ ký).

Server trả SignedPolicy { document (base64 của canonical JSON), signature (Ed25519, base64),
signing_key_id, effective_revision }. Agent chỉ áp dụng khi:
  1. chữ ký đúng với khóa công khai đã ghim lúc ghép đôi (verify trên đúng chuỗi byte nhận được),
  2. tài liệu đúng là của thiết bị này,
  3. effective_revision lớn hơn bản đang áp (chống quay lui).
Sai bất kỳ điều nào: bỏ qua, giữ chính sách hợp lệ cuối cùng.

GHI CHÚ: cấu trúc bên trong `document` do agent-sync-protocol.md §5 quy định. Phần đọc tài liệu
(_find_*) được viết để chịu được vài cách đặt tên khác nhau; khi có Contract Pack thì đối chiếu
lại tên trường và chạy test với bộ golden vectors.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from time_tracker import DEFAULT_SCHEDULE, DEFAULT_WEEKDAY_MIN, DEFAULT_WEEKEND_MIN, QuotaPolicy

CATEGORY_CODES = ("EDUCATION", "ENTERTAINMENT", "SOCIAL_NETWORKING", "GAMING", "AGE_INAPPROPRIATE", "UNCLASSIFIED")
DEFAULT_PRECEDENCE = ["EXEMPTION", "LOCK_COMMAND", "SCHEDULE_OR_QUOTA", "ALLOW_RULE", "BLOCK_RULE",
                      "CATEGORY_BLOCK", "DEFAULT_ALLOW"]
MAX_DOCUMENT_BYTES = 1024 * 1024


class PolicyRejected(Exception):
    pass


def verify_signed_policy(signed: dict, public_key_b64: str, device_id: str, applied_revision: int) -> tuple[bytes, dict]:
    try:
        doc_bytes = base64.b64decode(signed["document"], validate=True)
        sig = base64.b64decode(signed["signature"], validate=True)
        revision = int(signed["effective_revision"])
    except (KeyError, ValueError, TypeError) as exc:
        raise PolicyRejected(f"SignedPolicy sai dạng: {exc}") from exc
    if len(doc_bytes) > MAX_DOCUMENT_BYTES:
        raise PolicyRejected("Tài liệu chính sách quá 1 MiB")
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(sig, doc_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise PolicyRejected("Chữ ký chính sách không hợp lệ") from exc

    doc = json.loads(doc_bytes.decode("utf-8"))
    doc_device = _find_scalar(doc, ("device_id",))
    if doc_device is not None and str(doc_device) != str(device_id):
        raise PolicyRejected("Chính sách không phải của thiết bị này")
    doc_rev = _find_scalar(doc, ("effective_revision",))
    if doc_rev is not None and int(doc_rev) != revision:
        raise PolicyRejected("effective_revision trong tài liệu khác ngoài phong bì")
    if revision <= int(applied_revision):
        raise PolicyRejected(f"Revision {revision} không mới hơn bản đang áp {applied_revision}")
    return doc_bytes, doc


# ----------------------------------------------------------------- đọc tài liệu
def _walk(obj):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)


def _find_scalar(doc, keys):
    for d in _walk(doc):
        for k in keys:
            if k in d and not isinstance(d[k], (dict, list)):
                return d[k]
    return None


def _find_value(doc, keys):
    for d in _walk(doc):
        for k in keys:
            if k in d:
                return d[k]
    return None


def _find_content(doc) -> dict:
    for d in _walk(doc):
        if "weekday_quota_min" in d and "schedule_slots" in d:
            return d
    raise PolicyRejected("Không tìm thấy nội dung chính sách (PolicyContent) trong tài liệu")


def _find_category_domains(doc) -> dict[str, list[str]]:
    """Danh sách tên miền của từng nhóm (bộ dữ liệu phân loại đi kèm chính sách)."""
    for key in ("category_domains", "category_lists", "classification", "classifications",
                "domain_categories", "dataset"):
        val = _find_value(doc, (key,))
        if isinstance(val, dict):
            found = {c: [str(x).lower() for x in val.get(c, []) if isinstance(x, str)] for c in CATEGORY_CODES}
            if any(found.values()):
                return found
            # dạng {"categories": {"GAMING": [...]}}
            inner = val.get("categories") if isinstance(val.get("categories"), dict) else None
            if inner:
                return {c: [str(x).lower() for x in inner.get(c, [])] for c in CATEGORY_CODES}
    return {c: [] for c in CATEGORY_CODES}


def _exemption_domains(exemptions) -> list[str]:
    out: list[str] = []
    for e in exemptions or []:
        if isinstance(e, str):
            out.append(e.lower())
            continue
        if not isinstance(e, dict):
            continue
        for k in ("domain", "hostname", "value", "host"):
            if isinstance(e.get(k), str):
                out.append(e[k].lower())
        for k in ("domains", "hostnames"):
            if isinstance(e.get(k), list):
                out.extend(str(x).lower() for x in e[k])
    return out


@dataclass
class AppRule:
    action: str          # ALLOW | BLOCK
    match_type: str      # EXE_NAME | SHA256
    value: str
    reason: str


@dataclass
class DomainRule:
    action: str
    domain: str
    include_subdomains: bool
    reason: str


@dataclass
class EffectivePolicy:
    revision: int = 0
    policy_id: str | None = None
    time_zone: str | None = None
    quota: QuotaPolicy = field(default_factory=QuotaPolicy)
    safesearch_enabled: bool = True
    categories: dict[str, str] = field(default_factory=lambda: {c: "ALLOW" for c in CATEGORY_CODES})
    category_domains: dict[str, list[str]] = field(default_factory=lambda: {c: [] for c in CATEGORY_CODES})
    app_rules: list[AppRule] = field(default_factory=list)
    domain_rules: list[DomainRule] = field(default_factory=list)
    exemption_domains: list[str] = field(default_factory=list)
    exemptions_raw: list = field(default_factory=list)
    precedence: list[str] = field(default_factory=lambda: list(DEFAULT_PRECEDENCE))

    @classmethod
    def server_default(cls) -> "EffectivePolicy":
        """Bản mặc định của server cho trẻ mới: 120/180 phút, cấm 22:00–06:00, chặn nhóm không phù hợp, bật SafeSearch."""
        p = cls()
        p.quota = QuotaPolicy(DEFAULT_WEEKDAY_MIN, DEFAULT_WEEKEND_MIN, DEFAULT_SCHEDULE)
        p.categories["AGE_INAPPROPRIATE"] = "BLOCK"
        return p

    @classmethod
    def from_document(cls, doc: dict, revision: int) -> "EffectivePolicy":
        content = _find_content(doc)
        p = cls()
        p.revision = int(revision)
        p.policy_id = _find_scalar(doc, ("policy_id",))
        p.time_zone = _find_scalar(doc, ("time_zone", "child_time_zone"))
        timing = _find_value(doc, ("enforcement", "timing")) or {}
        marks = timing.get("warning_minutes") if isinstance(timing, dict) else None
        grace = timing.get("grace_period_sec") if isinstance(timing, dict) else None
        p.quota = QuotaPolicy(
            weekday_quota_min=int(content["weekday_quota_min"]),
            weekend_quota_min=int(content["weekend_quota_min"]),
            schedule_slots=str(content["schedule_slots"]),
            warning_marks_sec=tuple(int(m) * 60 for m in marks) if marks else (600, 300, 60),
            grace_period_sec=int(grace) if grace else 60,
        )
        p.safesearch_enabled = bool(content.get("safesearch_enabled", True))
        cats = content.get("categories") or {}
        p.categories = {c: str(cats.get(c, "ALLOW")).upper() for c in CATEGORY_CODES}
        p.app_rules = [AppRule(r["action"], r["match_type"], str(r["value"]).lower(), r.get("reason", ""))
                       for r in content.get("applications", [])]
        p.domain_rules = [DomainRule(r["action"], str(r["domain"]).lower(), bool(r.get("include_subdomains")),
                                     r.get("reason", "")) for r in content.get("domains", [])]
        p.category_domains = _find_category_domains(doc)
        exemptions = _find_value(doc, ("exemptions", "exempted_resources"))
        p.exemptions_raw = exemptions if isinstance(exemptions, list) else []
        p.exemption_domains = _exemption_domains(p.exemptions_raw)
        prec = _find_value(doc, ("precedence",))
        if isinstance(prec, list) and prec:
            p.precedence = [str(x) for x in prec]
        return p
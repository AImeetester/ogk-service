"""Xác minh và đọc chính sách đã ký từ server (F4: chính sách có phiên bản và chữ ký).

Theo agent-sync-protocol.md §5 (Contract Pack v1.8.0 của ogk-server). Server trả
    SignedPolicy { document: base64(canonical JSON), signature: Ed25519 trên đúng các byte đó,
                   signing_key_id, effective_revision }
Agent chỉ áp dụng khi:
  1. chữ ký đúng với khóa công khai đã ghim lúc ghép đôi (verify trên đúng chuỗi byte nhận được),
  2. document.device_id đúng là thiết bị này,
  3. effective_revision lớn hơn bản đang áp (chống quay lui; bằng nhau thì bỏ qua).
Sai bất kỳ điều nào: giữ chính sách hợp lệ cuối cùng. Mất mạng bao lâu cũng không nới lỏng.

Tài liệu (schema "ogk.policy/1"):
  { device_id, child_id, effective_revision, source: {policy_id, scope, version}, time_zone,
    screen_time: {weekday_quota_min, weekend_quota_min, warning_thresholds_min, grace_period_sec, schedule_slots},
    applications: [...], domains: [...], categories: {CODE: {action, domains: [...]}},
    safesearch_enabled, exemptions: [{kind, value, include_subdomains, purpose}], precedence: [...] }
"""
from __future__ import annotations

import base64
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from time_tracker import DEFAULT_SCHEDULE, DEFAULT_WEEKDAY_MIN, DEFAULT_WEEKEND_MIN, QuotaPolicy

SCHEMA = "ogk.policy/1"
CATEGORY_CODES = ("EDUCATION", "ENTERTAINMENT", "SOCIAL_NETWORKING", "GAMING", "AGE_INAPPROPRIATE", "UNCLASSIFIED")
PRECEDENCE_KINDS = {"EXEMPTION", "LOCK_COMMAND", "SCHEDULE_OR_QUOTA", "ALLOW_RULE", "BLOCK_RULE",
                    "CATEGORY_BLOCK", "DEFAULT_ALLOW"}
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
    if doc.get("schema", SCHEMA) != SCHEMA:
        raise PolicyRejected(f"Không hiểu schema {doc.get('schema')}")
    if str(doc.get("device_id")) != str(device_id):
        raise PolicyRejected("Chính sách không phải của thiết bị này")
    if int(doc.get("effective_revision", revision)) != revision:
        raise PolicyRejected("effective_revision trong tài liệu khác ngoài phong bì")
    if revision <= int(applied_revision):
        raise PolicyRejected(f"Revision {revision} không mới hơn bản đang áp {applied_revision}")
    unknown = [k for k in doc.get("precedence", []) if k not in PRECEDENCE_KINDS]
    if unknown:
        raise PolicyRejected(f"precedence có loại lạ {unknown}: không đoán thứ tự")
    return doc_bytes, doc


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
class Exemption:
    kind: str            # DOMAIN | EXE_NAME | SHA256
    value: str
    include_subdomains: bool = True
    purpose: str = ""


def _baseline_exemptions() -> list[Exemption]:
    """Danh sách miễn chặn nhúng trong bộ cài (exemption-baseline.json của Contract Pack): dùng khi chưa có
    chính sách hợp lệ nào (agent-sync-protocol §5 quy tắc 6)."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    try:
        data = json.loads((base / "exemption_baseline.json").read_text(encoding="utf-8"))
        return [Exemption(r["kind"], str(r["value"]).lower(), bool(r.get("include_subdomains", True)),
                          r.get("purpose", "")) for r in data.get("resources", [])]
    except (OSError, ValueError, KeyError):
        return []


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
    exemptions: list[Exemption] = field(default_factory=_baseline_exemptions)
    precedence: list[str] = field(default_factory=lambda: list(DEFAULT_PRECEDENCE))

    @property
    def exemption_domains(self) -> list[Exemption]:
        return [e for e in self.exemptions if e.kind == "DOMAIN"]

    @classmethod
    def server_default(cls) -> "EffectivePolicy":
        """Giống bản mặc định server tạo cho trẻ mới: 120/180 phút, cấm 22:00–06:00, chặn nhóm không phù hợp,
        bật SafeSearch. Chỉ dùng khi đã ghép đôi mà chưa tải được chính sách lần nào."""
        p = cls()
        p.quota = QuotaPolicy(DEFAULT_WEEKDAY_MIN, DEFAULT_WEEKEND_MIN, DEFAULT_SCHEDULE)
        p.categories["AGE_INAPPROPRIATE"] = "BLOCK"
        return p

    @classmethod
    def from_document(cls, doc: dict, revision: int) -> "EffectivePolicy":
        st = doc["screen_time"]
        p = cls()
        p.revision = int(revision)
        p.policy_id = (doc.get("source") or {}).get("policy_id")
        p.time_zone = doc.get("time_zone")
        p.quota = QuotaPolicy(
            weekday_quota_min=int(st["weekday_quota_min"]),
            weekend_quota_min=int(st["weekend_quota_min"]),
            schedule_slots=str(st["schedule_slots"]),
            warning_marks_sec=tuple(sorted((int(m) * 60 for m in st.get("warning_thresholds_min", [10, 5, 1])),
                                           reverse=True)),
            grace_period_sec=int(st.get("grace_period_sec", 60)),
        )
        p.safesearch_enabled = bool(doc.get("safesearch_enabled", True))
        cats = doc.get("categories") or {}
        p.categories = {c: str((cats.get(c) or {}).get("action", "ALLOW")).upper() for c in CATEGORY_CODES}
        p.category_domains = {c: [str(d).lower() for d in (cats.get(c) or {}).get("domains", [])] for c in CATEGORY_CODES}
        p.app_rules = [AppRule(r["action"], r["match_type"], str(r["value"]).lower(), r.get("reason", ""))
                       for r in doc.get("applications", [])]
        p.domain_rules = [DomainRule(r["action"], str(r["domain"]).lower(), bool(r.get("include_subdomains")),
                                     r.get("reason", "")) for r in doc.get("domains", [])]
        p.exemptions = [Exemption(e["kind"], str(e["value"]).lower(), bool(e.get("include_subdomains", False)),
                                  e.get("purpose", "")) for e in doc.get("exemptions", [])]
        p.precedence = [str(x) for x in doc.get("precedence") or DEFAULT_PRECEDENCE]
        return p
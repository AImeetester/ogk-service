"""Quyết định lọc một tên miền theo chính sách đã ký (F2).

Thứ tự đọc từ mảng `precedence` trong chính sách đã ký, không viết cứng (agent-sync-protocol §5, v1.4.0):
    EXEMPTION > LOCK_COMMAND > SCHEDULE_OR_QUOTA > ALLOW_RULE > BLOCK_RULE > CATEGORY_BLOCK > DEFAULT_ALLOW
Loại đầu tiên khớp sẽ quyết định. Lúc có lệnh khóa, ngoài giờ hoặc hết hạn mức thì mọi trang bị chặn trừ
tài nguyên miễn chặn. Kết nối của chính agent tới server (và chặn DoH) đứng ngoài luật của phụ huynh,
nếu không agent sẽ mất đường nhận lệnh UNLOCK.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

try:
    from publicsuffixlist import PublicSuffixList
    # Chỉ dùng phần ICANN của danh sách hậu tố, giống server (tldextract mặc định). Nếu dùng cả phần
    # "private" thì x.trafficmanager.net bị coi là tên miền gốc và server từ chối (INVALID_SUBJECT).
    _PSL = PublicSuffixList(only_icann=True)
except Exception:  # pragma: no cover
    _PSL = None

from policy import CATEGORY_CODES, EffectivePolicy

# Điểm cuối DNS-over-HTTPS phổ biến: chặn để trình duyệt không vượt DNS proxy (Phụ lục đề: 5 điểm DoH).
DOH_DOMAINS = {
    "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com", "dns.quad9.net", "dns11.quad9.net",
    "doh.opendns.com", "dns.adguard.com", "dns.adguard-dns.com", "doh.cleanbrowsing.org",
    "dns.nextdns.io", "doh.dns.sb", "chrome.cloudflare-dns.com",
}
# Tên miền "canary" của Firefox: trả NXDOMAIN thì Firefox tự tắt DoH mặc định.
DOH_CANARY = "use-application-dns.net"

SAFESEARCH_YOUTUBE = {"www.youtube.com", "m.youtube.com", "youtube.com", "youtubei.googleapis.com",
                      "youtube.googleapis.com", "www.youtube-nocookie.com"}


def normalize_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    try:
        d = d.encode("idna").decode("ascii") if any(ord(ch) > 127 for ch in d) else d
    except UnicodeError:
        pass
    return d


def registrable_domain(domain: str) -> str:
    """Tên miền gốc (eTLD+1), ví dụ m.youtube.com -> youtube.com, abc.edu.vn -> abc.edu.vn."""
    d = normalize_domain(domain)
    if _PSL is not None:
        rd = _PSL.privatesuffix(d)
        if rd:
            return rd
    parts = [p for p in d.split(".") if p]
    if len(parts) >= 3 and parts[-1] == "vn" and parts[-2] in {"com", "edu", "gov", "net", "org", "ac", "int", "info", "name", "pro", "health", "biz"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else d


_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


def is_reportable_subject(subject: str) -> bool:
    """Server chỉ nhận subject là tên miền gốc thật: chữ thường, có hậu tố ICANN đã biết, không phải IP.
    Tên nội bộ (wpad.home, router.lan), tên có dấu gạch dưới, tra ngược .arpa... thì không ghi sự kiện."""
    labels = subject.split(".")
    if len(subject) > 253 or len(labels) < 2 or labels[-1].isdigit():
        return False
    if not all(_LABEL.fullmatch(x) for x in labels):
        return False
    return _PSL is not None and _PSL.privatesuffix(subject, accept_unknown=False) == subject


def _match(qname: str, target: str, include_subdomains: bool = True) -> bool:
    return qname == target or (include_subdomains and qname.endswith("." + target))


def safesearch_target(qname: str) -> str | None:
    labels = qname.split(".")
    # www.google.com, www.google.com.vn, google.co.uk ...
    if ("google" in labels and labels[0] in ("www", "google")
            and labels.index("google") <= 1 and len(labels) - labels.index("google") <= 3):
        return "forcesafesearch.google.com"
    if qname in SAFESEARCH_YOUTUBE:
        return "restrict.youtube.com"
    if qname in ("www.bing.com", "bing.com"):
        return "strict.bing.com"
    if qname in ("duckduckgo.com", "www.duckduckgo.com"):
        return "safe.duckduckgo.com"
    return None


@dataclass
class LockState:
    lock_command: bool = False          # lệnh khẩn LOCK đang có hiệu lực
    schedule_or_quota: bool = False     # ngoài khung giờ, hoặc hết hạn mức (kể cả hết ân hạn)


@dataclass
class Decision:
    action: str                 # allow | block | safesearch
    qname: str
    subject: str                # tên miền gốc (đúng dạng subject của sự kiện)
    reason: str
    set_by: str                 # parent | system_safety | default
    rule: str                   # loại trong precedence đã quyết định
    safesearch_cname: str | None = None
    notify: bool = True         # có báo Tray không (DoH chạy ngầm thì không)

    def as_dict(self) -> dict:
        return self.__dict__.copy()


class DomainPolicyFilter:
    def __init__(self, policy: EffectivePolicy | None = None, internal_allow: set[str] | None = None):
        self.internal_allow = {normalize_domain(d) for d in (internal_allow or set())}
        self.set_policy(policy or EffectivePolicy.server_default())

    def set_policy(self, policy: EffectivePolicy) -> None:
        self.policy = policy

    def _category_block(self, q: str) -> str | None:
        """Giống server: tên miền nằm trong danh sách nhóm nào thì theo nhóm đó; không nằm trong nhóm nào
        thì theo UNCLASSIFIED. Trả mã nhóm bị chặn, hoặc None."""
        listed = [c for c in CATEGORY_CODES if c != "UNCLASSIFIED"
                  and any(_match(q, d) for d in self.policy.category_domains.get(c, []))]
        if listed:
            blocked = [c for c in listed if self.policy.categories.get(c) == "BLOCK"]
            return blocked[0] if blocked else None
        return "UNCLASSIFIED" if self.policy.categories.get("UNCLASSIFIED") == "BLOCK" else None

    def evaluate(self, raw_domain: str, lock: LockState | None = None) -> Decision:
        q = normalize_domain(raw_domain)
        subject = registrable_domain(q)
        lock = lock or LockState()
        pol = self.policy

        if any(_match(q, d) for d in self.internal_allow):
            return Decision("allow", q, subject, "Kết nối của OpenGuard Kids", "system_safety", "INTERNAL", notify=False)
        if q == DOH_CANARY or any(_match(q, d) for d in DOH_DOMAINS):
            return Decision("block", q, subject, "Chặn DNS mã hóa để bộ lọc hoạt động đúng", "system_safety",
                            "DOH", notify=False)

        for kind in pol.precedence:
            if kind == "EXEMPTION":
                if any(_match(q, e.value, e.include_subdomains) for e in pol.exemption_domains):
                    return Decision("allow", q, subject, "Luôn được phép (trang thiết yếu, khẩn cấp)", "system_safety", kind)
            elif kind == "LOCK_COMMAND":
                if lock.lock_command:
                    return Decision("block", q, subject, "Bố mẹ đang tạm khóa máy", "parent", kind, notify=False)
            elif kind == "SCHEDULE_OR_QUOTA":
                if lock.schedule_or_quota:
                    return Decision("block", q, subject, "Ngoài giờ được dùng hoặc đã hết giờ hôm nay", "parent",
                                    kind, notify=False)
            elif kind == "ALLOW_RULE":
                for r in pol.domain_rules:
                    if r.action == "ALLOW" and _match(q, r.domain, r.include_subdomains):
                        return self._with_safesearch(Decision("allow", q, subject, r.reason or "Bố mẹ cho phép", "parent", kind))
            elif kind == "BLOCK_RULE":
                for r in pol.domain_rules:
                    if r.action == "BLOCK" and _match(q, r.domain, r.include_subdomains):
                        return Decision("block", q, subject, r.reason or "Bố mẹ chặn trang này", "parent", kind)
            elif kind == "CATEGORY_BLOCK":
                cat = self._category_block(q)
                if cat:
                    return Decision("block", q, subject, f"Trang thuộc nhóm bị chặn: {CATEGORY_LABELS.get(cat, cat)}",
                                    "parent", kind)
            elif kind == "DEFAULT_ALLOW":
                return self._with_safesearch(Decision("allow", q, subject, "Mặc định cho phép", "default", kind))
        return self._with_safesearch(Decision("allow", q, subject, "Mặc định cho phép", "default", "DEFAULT_ALLOW"))

    def _with_safesearch(self, d: Decision) -> Decision:
        if self.policy.safesearch_enabled:
            target = safesearch_target(d.qname)
            if target:
                d.action, d.safesearch_cname = "safesearch", target
                d.reason, d.set_by = "Tìm kiếm an toàn (SafeSearch) luôn bật", "parent"
        return d


CATEGORY_LABELS = {
    "EDUCATION": "Giáo dục", "ENTERTAINMENT": "Giải trí", "SOCIAL_NETWORKING": "Mạng xã hội",
    "GAMING": "Trò chơi", "AGE_INAPPROPRIATE": "Không phù hợp lứa tuổi", "UNCLASSIFIED": "Chưa phân loại",
}
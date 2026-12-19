"""Quyết định lọc một tên miền theo chính sách đã ký (F2).

Thứ tự đọc từ mảng `precedence` trong chính sách (mặc định v1.4.0):
    EXEMPTION > LOCK_COMMAND > SCHEDULE_OR_QUOTA > ALLOW_RULE > BLOCK_RULE > CATEGORY_BLOCK > DEFAULT_ALLOW
LOCK_COMMAND và SCHEDULE_OR_QUOTA khóa cả máy (Tray gọi LockWorkStation), nên ở tầng DNS hai bước này
không chặn thêm gì: nếu chặn DNS lúc khóa, agent sẽ mất đường nhận lệnh UNLOCK từ server.
"""
from __future__ import annotations

from dataclasses import dataclass

try:
    from publicsuffixlist import PublicSuffixList
    _PSL = PublicSuffixList()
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
class Decision:
    action: str                 # allow | block | safesearch
    qname: str
    subject: str                # tên miền gốc (đúng dạng subject của sự kiện)
    reason: str
    set_by: str                 # parent | system_safety | default
    rule: str                   # bước trong precedence đã quyết định
    safesearch_cname: str | None = None
    notify: bool = True         # có báo Tray không (DoH chạy ngầm thì không)

    def as_dict(self) -> dict:
        return self.__dict__.copy()


class DomainPolicyFilter:
    def __init__(self, policy: EffectivePolicy | None = None, internal_allow: set[str] | None = None,
                 safety_exemptions: set[str] | None = None):
        self.internal_allow = {normalize_domain(d) for d in (internal_allow or set())}
        # Miễn chặn tối thiểu kể cả khi chính sách chưa kịp tải (NT6).
        self.safety_exemptions = {normalize_domain(d) for d in (safety_exemptions or set())}
        self.set_policy(policy or EffectivePolicy.server_default())

    def set_policy(self, policy: EffectivePolicy) -> None:
        self.policy = policy
        self.exemptions = set(policy.exemption_domains) | self.safety_exemptions
        self.allow_rules = [r for r in policy.domain_rules if r.action == "ALLOW"]
        self.block_rules = [r for r in policy.domain_rules if r.action == "BLOCK"]
        self.blocked_categories = [c for c in CATEGORY_CODES if policy.categories.get(c) == "BLOCK"]
        self._all_classified = {d for c in CATEGORY_CODES for d in policy.category_domains.get(c, [])}

    def _category_of(self, qname: str) -> str:
        for c in CATEGORY_CODES:
            if c == "UNCLASSIFIED":
                continue
            for d in self.policy.category_domains.get(c, []):
                if _match(qname, d):
                    return c
        return "UNCLASSIFIED"

    def evaluate(self, raw_domain: str) -> Decision:
        q = normalize_domain(raw_domain)
        subject = registrable_domain(q)

        # Kênh của chính agent tới server và DoH: ngoài luật của phụ huynh.
        if any(_match(q, d) for d in self.internal_allow):
            return Decision("allow", q, subject, "Kết nối của OpenGuard Kids", "system_safety", "INTERNAL", notify=False)
        if q == DOH_CANARY or any(_match(q, d) for d in DOH_DOMAINS):
            return Decision("block", q, subject, "Chặn DNS mã hóa để bộ lọc hoạt động đúng", "system_safety",
                            "DOH", notify=False)

        for step in self.policy.precedence:
            if step == "EXEMPTION":
                if any(_match(q, d) for d in self.exemptions):
                    return Decision("allow", q, subject, "Luôn được phép (trang thiết yếu, khẩn cấp)", "system_safety", step)
            elif step == "ALLOW_RULE":
                for r in self.allow_rules:
                    if _match(q, r.domain, r.include_subdomains):
                        return self._with_safesearch(Decision("allow", q, subject, r.reason or "Bố mẹ cho phép", "parent", step))
            elif step == "BLOCK_RULE":
                for r in self.block_rules:
                    if _match(q, r.domain, r.include_subdomains):
                        return Decision("block", q, subject, r.reason or "Bố mẹ chặn trang này", "parent", step)
            elif step == "CATEGORY_BLOCK":
                if self.blocked_categories:
                    cat = self._category_of(q)
                    if cat in self.blocked_categories:
                        return Decision("block", q, subject, f"Trang thuộc nhóm bị chặn: {CATEGORY_LABELS.get(cat, cat)}",
                                        "parent", step)
            elif step == "DEFAULT_ALLOW":
                return self._with_safesearch(Decision("allow", q, subject, "Mặc định cho phép", "default", step))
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
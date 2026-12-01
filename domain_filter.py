SAFESEARCH_TARGETS: dict[str, str] = {
    "google.com": "forcesafesearch.google.com",
    "youtube.com": "restrict.youtube.com",
    "bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
}


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def extract_root_domain(domain: str) -> str:
    """Lấy tên miền cấp 2 đơn giản (ví dụ sub.example.edu.vn -> edu.vn hoặc example.com)."""
    parts = [p for p in normalize_domain(domain).split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return normalize_domain(domain)


class DomainPolicyFilter:
    def __init__(
        self,
        exempt_domains: set[str] | None = None,
        blocked_domains: dict[str, dict] | None = None,
        allowed_domains: set[str] | None = None,
        enforce_safesearch: bool = True,
    ):
        # Danh sách miễn chặn vĩnh viễn: cổng trường, tổng đài 111, cứu hộ khẩn cấp...
        self.exempt_domains = {normalize_domain(d) for d in (exempt_domains or set())}
        # Map domain -> {"reason": "...", "set_by": "parent", "category": "..."}
        self.blocked_domains = {
            normalize_domain(k): v for k, v in (blocked_domains or {}).items()
        }
        self.allowed_domains = {normalize_domain(d) for d in (allowed_domains or set())}
        self.enforce_safesearch = enforce_safesearch

    def _matches_domain_or_subdomain(self, qname: str, target: str) -> bool:
        return qname == target or qname.endswith(f".{target}")

    def evaluate(self, raw_domain: str) -> dict:
        qname = normalize_domain(raw_domain)
        subject = extract_root_domain(qname)

        # 1. Ưu tiên cao nhất: danh sách miễn chặn vĩnh viễn (an toàn tuyệt đối)
        for ex in self.exempt_domains:
            if self._matches_domain_or_subdomain(qname, ex):
                return {
                    "action": "allow",
                    "qname": qname,
                    "subject": subject,
                    "reason": "Miễn chặn vĩnh viễn (dịch vụ thiết yếu / giáo dục / khẩn cấp)",
                    "set_by": "system_safety",
                    "safesearch_cname": None,
                }

        # 2. Kiểm tra danh sách chặn theo tên miền và toàn bộ subdomain
        for dom, rule in self.blocked_domains.items():
            if self._matches_domain_or_subdomain(qname, dom):
                return {
                    "action": "block",
                    "qname": qname,
                    "subject": subject,
                    "reason": rule.get("reason", "Tên miền nằm trong danh sách chặn"),
                    "set_by": rule.get("set_by", "parent"),
                    "category": rule.get("category", "blocked"),
                    "safesearch_cname": None,
                }

        # 3. Kiểm tra danh sách cho phép rõ ràng
        for alw in self.allowed_domains:
            if self._matches_domain_or_subdomain(qname, alw):
                return {
                    "action": "allow",
                    "qname": qname,
                    "subject": subject,
                    "reason": "Tên miền được phép",
                    "set_by": "parent",
                    "safesearch_cname": None,
                }

        # 4. Cưỡng chế SafeSearch cho công cụ tìm kiếm / video nếu bật
        if self.enforce_safesearch:
            for search_dom, cname_target in SAFESEARCH_TARGETS.items():
                if self._matches_domain_or_subdomain(qname, search_dom):
                    return {
                        "action": "safesearch",
                        "qname": qname,
                        "subject": subject,
                        "reason": "Áp dụng SafeSearch bắt buộc",
                        "set_by": "system_safety",
                        "safesearch_cname": cname_target,
                    }

        return {
            "action": "allow",
            "qname": qname,
            "subject": subject,
            "reason": "Mặc định cho phép",
            "set_by": "default",
            "safesearch_cname": None,
        }


if __name__ == "__main__":
    flt = DomainPolicyFilter(
        exempt_domains={"tongdai111.vn", "cuuho.example.edu.vn"},
        blocked_domains={
            "game-test.example.org": {
                "reason": "Chặn nhóm trò chơi theo cấu hình của phụ huynh",
                "set_by": "parent",
                "category": "games",
            }
        },
        allowed_domains={"hoclieu.example.edu.vn"},
        enforce_safesearch=True,
    )

    samples = [
        "sub.game-test.example.org",
        "hoclieu.example.edu.vn",
        "tongdai111.vn",
        "www.google.com",
    ]
    for s in samples:
        print(s, "->", flt.evaluate(s))
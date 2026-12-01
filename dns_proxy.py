import socket
import struct
from domain_filter import DomainPolicyFilter


def parse_qname(packet: bytes) -> tuple[str, int] | None:
    """Đọc tên miền truy vấn từ phần Question của gói tin DNS."""
    if len(packet) < 12:
        return None
    idx = 12
    labels: list[str] = []
    while idx < len(packet):
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        if idx + length > len(packet):
            return None
        labels.append(packet[idx : idx + length].decode("utf-8", errors="ignore"))
        idx += length
    # Sau byte 0 kết thúc qname là QTYPE (2 bytes) và QCLASS (2 bytes)
    if idx + 4 > len(packet):
        return None
    qname = ".".join(labels)
    return qname, idx + 4


def encode_domain_name(name: str) -> bytes:
    parts = [p for p in name.strip(".").split(".") if p]
    out = bytearray()
    for p in parts:
        b = p.encode("utf-8")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def build_nxdomain_response(query: bytes, question_end: int) -> bytes:
    """Trả về phản hồi DNS RCODE=3 (NXDOMAIN) cho tên miền bị chặn."""
    tx_id = query[:2]
    # QR=1 (response), Opcode=0, RD=1, RA=1, RCODE=3 (NXDOMAIN) -> 0x8183
    flags = struct.pack("!H", 0x8183)
    qdcount = struct.pack("!H", 1)
    ancount = struct.pack("!H", 0)
    nscount = struct.pack("!H", 0)
    arcount = struct.pack("!H", 0)
    header = tx_id + flags + qdcount + ancount + nscount + arcount
    question = query[12:question_end]
    return header + question


def build_cname_response(query: bytes, question_end: int, target_cname: str, ttl: int = 60) -> bytes:
    """Trả về bản ghi CNAME trỏ tới máy chủ SafeSearch."""
    tx_id = query[:2]
    # QR=1, RD=1, RA=1, RCODE=0 (No error) -> 0x8180
    flags = struct.pack("!H", 0x8180)
    qdcount = struct.pack("!H", 1)
    ancount = struct.pack("!H", 1)
    nscount = struct.pack("!H", 0)
    arcount = struct.pack("!H", 0)
    header = tx_id + flags + qdcount + ancount + nscount + arcount
    question = query[12:question_end]

    # Name pointer trỏ tới offset 12 (bắt đầu Question)
    name_ptr = struct.pack("!H", 0xC00C)
    rtype_cname = struct.pack("!H", 5)  # CNAME = 5
    rclass_in = struct.pack("!H", 1)     # IN = 1
    rttl = struct.pack("!I", ttl)
    rdata = encode_domain_name(target_cname)
    rdlength = struct.pack("!H", len(rdata))
    answer = name_ptr + rtype_cname + rclass_in + rttl + rdlength + rdata
    return header + question + answer


def forward_to_upstream(query: bytes, upstream_ip: str = "8.8.8.8", upstream_port: int = 53, timeout: float = 3.0) -> bytes | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
            up_sock.settimeout(timeout)
            up_sock.sendto(query, (upstream_ip, upstream_port))
            data, _ = up_sock.recvfrom(4096)
            return data
    except OSError:
        return None


class LocalDNSProxy:
    def __init__(
        self,
        domain_filter: DomainPolicyFilter,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstream_ip: str = "8.8.8.8",
        on_decision=None,
    ):
        self.domain_filter = domain_filter
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_ip = upstream_ip
        self.on_decision = on_decision
        self._stop = False

    def handle_packet(self, data: bytes) -> bytes | None:
        parsed = parse_qname(data)
        if not parsed:
            return None
        qname, question_end = parsed
        decision = self.domain_filter.evaluate(qname)

        if callable(self.on_decision):
            self.on_decision(decision)

        action = decision["action"]
        if action == "block":
            return build_nxdomain_response(data, question_end)
        if action == "safesearch" and decision.get("safesearch_cname"):
            return build_cname_response(data, question_end, decision["safesearch_cname"])
        return forward_to_upstream(data, upstream_ip=self.upstream_ip)

    def serve_forever(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((self.listen_host, self.listen_port))
            sock.settimeout(1.0)
            print(f"DNS Proxy đang lắng nghe tại {self.listen_host}:{self.listen_port}...")
            while not self._stop:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break

                resp = self.handle_packet(data)
                if resp:
                    try:
                        sock.sendto(resp, addr)
                    except OSError:
                        continue

    def stop(self) -> None:
        self._stop = True


if __name__ == "__main__":
    flt = DomainPolicyFilter(
        exempt_domains={"tongdai111.vn", "cuuho.example.edu.vn"},
        blocked_domains={
            "game-test.example.org": {
                "reason": "Tên miền nằm trong danh sách chặn trò chơi",
                "set_by": "parent",
                "category": "games",
            }
        },
        allowed_domains={"hoclieu.example.edu.vn"},
        enforce_safesearch=True,
    )

    def log_decision(d: dict) -> None:
        print(f"[{d['action'].upper()}] qname={d['qname']} | subject={d['subject']} | lý do={d['reason']}")

    proxy = LocalDNSProxy(domain_filter=flt, on_decision=log_decision)
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        proxy.stop()
        print("Đã dừng DNS Proxy.")
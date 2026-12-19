"""DNS proxy cục bộ tại 127.0.0.1:53 (và [::1]:53) để lọc website (F2).

- Chặn: trả NXDOMAIN (TTL ngắn) và báo Tray giải thích lý do (NT4), không giả vờ lỗi mạng.
- SafeSearch: trả CNAME sang forcesafesearch.google.com / restrict.youtube.com ... kèm bản ghi A/AAAA
  của đích (kiểm chứng bằng `nslookup www.google.com 127.0.0.1`).
- Cho phép: chuyển tiếp nguyên gói tin tới DNS gốc của card mạng (lưu lại trước khi đổi sang 127.0.0.1).
Có cả UDP và TCP (Windows chuyển sang TCP khi câu trả lời dài).
"""
from __future__ import annotations

import logging
import socket
import struct
import threading

from dnslib import CNAME, QTYPE, RCODE, RR, DNSRecord

log = logging.getLogger("ogk.dns")

BLOCK_TTL = 5


def forward(query: bytes, upstreams: list[str], timeout: float = 2.5) -> bytes | None:
    for ip in upstreams:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(query, (ip, 53))
                data, _ = s.recvfrom(65535)
                return data
        except OSError:
            continue
    return None


class LocalDNSProxy:
    def __init__(self, evaluate, upstreams: list[str], listen: list[tuple[str, int]] | None = None):
        """evaluate(qname) -> Decision (domain_filter.Decision) — thường là AgentRunner.evaluate_domain."""
        self.evaluate = evaluate
        self.upstreams = upstreams
        self.listen = listen or [("127.0.0.1", 53), ("::1", 53)]
        self._socks: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()

    # --------------------------------------------------------------- xử lý
    def handle(self, data: bytes) -> bytes | None:
        try:
            req = DNSRecord.parse(data)
        except Exception:
            return None
        if not req.questions:
            return forward(data, self.upstreams)
        q = req.questions[0]
        qname = str(q.qname).rstrip(".")
        try:
            d = self.evaluate(qname)
        except Exception:
            log.exception("evaluate lỗi, cho qua")
            return forward(data, self.upstreams)

        if d.action == "block":
            reply = req.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()
        if d.action == "safesearch" and d.safesearch_cname and q.qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.ANY):
            return self._safesearch_reply(req, d.safesearch_cname)
        return forward(data, self.upstreams)

    def _safesearch_reply(self, req: DNSRecord, target: str) -> bytes | None:
        q = req.questions[0]
        sub = DNSRecord.question(target, QTYPE[q.qtype])
        raw = forward(sub.pack(), self.upstreams)
        reply = req.reply()
        reply.add_answer(RR(q.qname, QTYPE.CNAME, rdata=CNAME(target + "."), ttl=300))
        if raw:
            try:
                for rr in DNSRecord.parse(raw).rr:
                    reply.add_answer(rr)
            except Exception:
                pass
        return reply.pack()

    # ---------------------------------------------------------------- mạng
    def start(self) -> list[str]:
        """Mở các cổng nghe được; trả danh sách địa chỉ đã mở (rỗng = không mở được)."""
        opened = []
        for host, port in self.listen:
            fam = socket.AF_INET6 if ":" in host else socket.AF_INET
            try:
                u = socket.socket(fam, socket.SOCK_DGRAM)
                u.bind((host, port))
                u.settimeout(1.0)
                if hasattr(socket, "SIO_UDP_CONNRESET"):
                    # Windows: tắt lỗi 10054. Nếu không, chỉ cần một máy khách đóng cổng trước khi nhận
                    # câu trả lời là lần recvfrom sau báo lỗi và luồng UDP chết, cả máy mất DNS.
                    u.ioctl(socket.SIO_UDP_CONNRESET, False)
                self._socks.append(u)
                self._spawn(self._serve_udp, u)
                t = socket.socket(fam, socket.SOCK_STREAM)
                t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                t.bind((host, port))
                t.listen(16)
                t.settimeout(1.0)
                self._socks.append(t)
                self._spawn(self._serve_tcp, t)
                opened.append(host)
            except OSError as exc:
                log.warning("Không mở được DNS proxy tại %s:%s (%s)", host, port, exc)
        return opened

    def _spawn(self, fn, sock) -> None:
        th = threading.Thread(target=fn, args=(sock,), daemon=True, name="ogk-dns")
        th.start()
        self._threads.append(th)

    def _serve_udp(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue  # lỗi của một máy khách, không phải của proxy: nghe tiếp
            except OSError:
                if self._stop.is_set():
                    return
                continue
            threading.Thread(target=self._answer_udp, args=(sock, data, addr), daemon=True).start()

    def _answer_udp(self, sock, data, addr) -> None:
        resp = self.handle(data)
        if resp:
            try:
                sock.sendto(resp, addr)
            except OSError:
                pass

    def _serve_tcp(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._answer_tcp, args=(conn,), daemon=True).start()

    def _answer_tcp(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5)
            try:
                hdr = conn.recv(2)
                if len(hdr) < 2:
                    return
                (n,) = struct.unpack("!H", hdr)
                data = b""
                while len(data) < n:
                    chunk = conn.recv(n - len(data))
                    if not chunk:
                        return
                    data += chunk
                resp = self.handle(data)
                if resp:
                    conn.sendall(struct.pack("!H", len(resp)) + resp)
            except OSError:
                return

    def stop(self) -> None:
        self._stop.set()
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
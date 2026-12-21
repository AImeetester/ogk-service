"""Kiểm thử agent trên Linux với server giả. Chạy: python -m pytest -q tests"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from dnslib import QTYPE, RCODE, DNSRecord
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from config import AgentConfig  # noqa: E402
from db_cache import LocalCacheDB  # noqa: E402
from device_api import DeviceApi  # noqa: E402
from dns_proxy import LocalDNSProxy  # noqa: E402
from domain_filter import DomainPolicyFilter, registrable_domain  # noqa: E402
from policy import EffectivePolicy, PolicyRejected, verify_signed_policy  # noqa: E402
from service_runner import AgentRunner  # noqa: E402
from sync_worker import ServerSync, load_cached_policy  # noqa: E402
from time_tracker import QuotaPolicy, ScreenTimeTracker, TrustedClock, get_tz  # noqa: E402
from tray_ipc import TrayIPCBridge, create_app  # noqa: E402

from fake_server import FakeServer  # noqa: E402

VN = get_tz("Asia/Ho_Chi_Minh")


class Env:
    def __init__(self, tmp: Path):
        self.srv = FakeServer()
        self.store = LocalCacheDB(tmp / "agent.db")
        self.clock = TrustedClock(self.store)
        self.cfg = AgentConfig(api_base="https://api.test/api/v1", child_windows_user="")
        self.api = DeviceApi(self.cfg, secret_file=tmp / "secret.bin", transport=self.srv.transport())
        self.runner = AgentRunner(self.store, self.clock, enforce_app_block=False, internal_allow={"api.test"})
        self.runner.watcher.scan = lambda *a, **k: {"started": [], "stopped": [], "blocked": []}
        self.sync = ServerSync(self.api, self.runner, self.store)
        self.bridge = TrayIPCBridge(self.runner, self.api, self.store, self.sync)
        self.runner.ipc_bridge = self.bridge
        self.bridge._token = "tok"
        self.http = TestClient(create_app(self.bridge))
        self.mono = 1000.0

    def ipc(self, path, body=None, token="tok"):
        return self.http.post(f"/v1/tray/{path}", json=body or {}, headers={"X-OGK-Token": token})

    def enroll(self):
        r = self.ipc("enroll", {"code": "7K3M-9QXR", "windows_user": "BeAn"})
        assert r.status_code == 200, r.text
        self.sync.step(self.mono)

    def tray_beat(self, idle=0):
        self.runner.on_tray_heartbeat("BeAn", idle, mono=self.mono)

    def advance(self, seconds, step=2.0, idle=0):
        """Mô phỏng thời gian trôi: Tray gửi heartbeat, runner chạy mỗi `step` giây."""
        t = 0.0
        out = None
        while t < seconds:
            self.mono += step
            self.srv.now += timedelta(seconds=step)
            t += step
            self.tray_beat(idle)
            out = self.runner.run_once(self.mono)
        return out


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


# ------------------------------------------------------------------ ghép đôi + chính sách
def test_enroll_persists_identity_and_applies_signed_policy(env, tmp_path):
    env.enroll()
    assert env.api.enrolled and env.api.device_id == env.srv.device_id
    assert env.runner.policy.revision == 1 and env.runner.policy.policy_id == env.srv.policy_id
    # Khởi động lại: danh tính đọc từ kho DPAPI, chính sách đọc từ SQLite và verify lại
    api2 = DeviceApi(env.cfg, secret_file=tmp_path / "secret.bin", transport=env.srv.transport())
    assert api2.device_id == env.srv.device_id
    cached = load_cached_policy(env.store, api2)
    assert cached is not None and cached.revision == 1


def test_wrong_code_and_double_enroll(env):
    assert env.ipc("enroll", {"code": "AAAA-BBBB"}).status_code == 422
    env.enroll()
    assert env.ipc("enroll", {"code": "7K3M-9QXR"}).status_code == 409


def test_tampered_or_old_policy_rejected(env):
    env.enroll()
    signed = env.srv.signed_policy()
    with pytest.raises(PolicyRejected):   # cùng revision -> không mới hơn
        verify_signed_policy(signed, env.api.public_key, env.api.device_id, applied_revision=1)
    env.srv.set_policy(weekday_quota_min=3)
    env.srv.tamper_next_policy = True    # sửa 1 byte sau khi ký
    env.sync.heartbeat()
    assert env.runner.policy.revision == 1   # giữ chính sách hợp lệ cuối cùng
    env.sync.heartbeat()                     # lần sau server gửi bản đúng
    assert env.runner.policy.revision == 2 and env.runner.policy.quota.weekday_quota_min == 3


def test_policy_for_other_device_rejected(env):
    env.enroll()
    signed = env.srv.signed_policy()
    with pytest.raises(PolicyRejected):
        verify_signed_policy(signed, env.api.public_key, "other-device", applied_revision=0)


# ------------------------------------------------------------------ đếm giờ (F1)
def test_quota_3_minutes_warnings_grace_then_lock(env):
    env.enroll()
    env.srv.set_policy(weekday_quota_min=3, weekend_quota_min=3, schedule_slots="1" * 336)
    env.sync.heartbeat()
    env.bridge.pop_notices()
    snap = env.advance(118)
    assert not snap["should_lock"] and 60 <= snap["remaining_sec"] <= 64
    notices = [n["type"] for n in env.bridge.pop_notices()]
    assert "quota_warning" in notices                     # mốc 10 phút + 5 phút gộp thành 1 cảnh báo khi quota chỉ 3 phút
    snap = env.advance(66)
    assert snap["lock_reason"] == "grace_period_60s" and snap["grace_remaining_sec"]
    assert "quota_warning" in [n["type"] for n in env.bridge.pop_notices()]   # mốc 1 phút
    snap = env.advance(62)
    assert snap["should_lock"] and snap["lock_reason"] == "daily_quota_exhausted"
    assert "locked" in [n["type"] for n in env.bridge.pop_notices()]
    beat = env.ipc("heartbeat", {"windows_user": "BeAn", "idle_sec": 0}).json()
    assert beat["should_lock"] is True and beat["remaining_sec"] == 0


def test_idle_and_locked_screen_not_counted(env):
    env.enroll()
    env.srv.set_policy(schedule_slots="1" * 336)
    env.sync.heartbeat()
    used0 = env.advance(10)["used_sec"]
    used1 = env.advance(60, idle=400)["used_sec"]           # rảnh > 5 phút
    assert used1 == used0
    env.runner.set_session_state(locked=True)
    used2 = env.advance(60)["used_sec"]
    assert used2 == used1
    env.runner.set_session_state(locked=False)
    assert env.advance(30)["used_sec"] >= used2 + 28


def test_tray_missing_pauses_instead_of_stopping(env):
    env.enroll()
    env.srv.set_policy(schedule_slots="1" * 336)
    env.sync.heartbeat()
    env.advance(10)
    used = env.runner.snapshot["used_sec"]
    for _ in range(20):                  # 40 giây không có heartbeat Tray
        env.mono += 2
        snap = env.runner.run_once(env.mono)
    # Trong 15 giây chờ Tray vẫn được coi là còn sống, sau đó dừng đếm hẳn
    assert env.runner.paused and snap["should_lock"] is False and used <= snap["used_sec"] <= used + 16
    stops = [e for e in env.store.get_pending_events(500) if e["type"] == "app_stop" and e["subject"] == "ogktray.exe"]
    assert stops, "Tray tắt phải được ghi nhận cho phụ huynh"
    env.advance(4)
    assert not env.runner.paused


def test_schedule_locks_immediately(env):
    env.enroll()
    env.srv.set_policy(schedule_slots="0" * 336)
    env.sync.heartbeat()
    snap = env.advance(2)
    assert snap["should_lock"] and snap["lock_reason"] == "outside_allowed_schedule"


def test_clock_tamper_does_not_extend_quota(tmp_path):
    store = LocalCacheDB(tmp_path / "c.db")
    clock = TrustedClock(store)
    server_now = datetime(2026, 12, 21, 3, 0, tzinfo=timezone.utc)
    clock.anchor(server_now, mono=0.0)
    tr = ScreenTimeTracker(store, QuotaPolicy(3, 3, "1" * 336), VN)
    for i in range(1, 61):
        tr.tick(clock.now(mono=i * 2.0), i * 2.0, active=True)
    used = tr.used_sec
    # Trẻ lùi giờ Windows 3 tiếng: đồng hồ tin cậy không đổi vì tính theo monotonic từ mốc server
    t = clock.now(mono=122.0)
    assert abs((t - server_now).total_seconds() - 122) < 1
    tr.tick(t, 122.0, active=True)
    assert tr.used_sec >= used and tr.local_date(t) == "2026-12-21"


def test_usage_persists_across_restart_and_new_day_resets(tmp_path):
    store = LocalCacheDB(tmp_path / "u.db")
    t0 = datetime(2026, 12, 21, 3, 0, tzinfo=timezone.utc)
    tr = ScreenTimeTracker(store, QuotaPolicy(120, 120, "1" * 336), VN)
    for i in range(31):
        tr.tick(t0 + timedelta(seconds=2 * i), 2.0 * i, active=True)
    tr.flush()
    tr2 = ScreenTimeTracker(store, QuotaPolicy(120, 120, "1" * 336), VN)
    r = tr2.tick(t0 + timedelta(seconds=70), 0.0, active=True)
    assert r["used_sec"] == 60
    r = tr2.tick(t0 + timedelta(hours=20), 2.0, active=True)    # sang ngày mới theo giờ VN
    assert r["used_sec"] <= 2 and r["local_date"] == "2026-12-22"


# ------------------------------------------------------------------ lệnh khẩn
def test_commands_lock_unlock_grant_dedupe_expiry(env):
    env.enroll()
    env.srv.set_policy(weekday_quota_min=3, schedule_slots="1" * 336)
    env.sync.heartbeat()
    lock = env.srv.add_command("LOCK")
    env.sync.heartbeat()
    assert env.runner.command_locked and env.srv.results[lock["command_id"]]["outcome"] == "EXECUTED"
    assert env.advance(2)["lock_reason"] == "parent_lock"
    locked_notes = [n for n in env.bridge.pop_notices() if n["type"] == "locked"]
    assert len(locked_notes) == 1 and locked_notes[0]["reason"] == "parent_lock"   # báo Tray đúng một lần
    # Lệnh tới lại (server chưa thấy result) -> không làm lần hai
    env.srv.results.pop(lock["command_id"])
    env.sync.heartbeat()
    assert env.srv.results[lock["command_id"]]["outcome"] == "EXECUTED"
    unlock = env.srv.add_command("UNLOCK")
    grant = env.srv.add_command("GRANT_EXTRA_TIME", minutes=15)
    expired = env.srv.add_command("LOCK", expires_in=-5)
    env.sync.heartbeat()
    assert not env.runner.command_locked
    assert env.srv.results[unlock["command_id"]]["outcome"] == "EXECUTED"
    assert env.srv.results[expired["command_id"]] == {"outcome": "FAILED", "executed_at": env.srv.results[expired["command_id"]]["executed_at"], "failure_code": "EXPIRED_ON_DEVICE"}
    assert env.runner.tracker.remaining_quota(env.clock.now()) >= 17 * 60 - 5
    assert "time_added" in [n["type"] for n in env.bridge.pop_notices()]
    assert grant["command_id"] in env.srv.results


def test_lock_persists_across_restart(env, tmp_path):
    env.enroll()
    env.srv.add_command("LOCK")
    env.sync.heartbeat()
    r2 = AgentRunner(env.store, env.clock)
    assert r2.command_locked


# ------------------------------------------------------------------ sự kiện + xóa + thu hồi
def test_events_upload_idempotent(env):
    env.enroll()
    env.runner.record_event("app_start", "notepad.exe")
    env.runner.record_event("app_stop", "notepad.exe", 120)
    env.runner.record_event("blocked_domain", "example-game.com", 99)
    env.sync.upload_events()
    assert len(env.srv.events) == 3 and env.store.count_pending_events() == 0
    for ev in env.srv.events.values():
        assert set(ev) == {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
        assert ev["duration_sec"] == (120 if ev["type"] == "app_stop" else 0)


def test_deletion_instruction_wipes_and_confirms(env):
    env.enroll()
    env.runner.record_event("app_start", "notepad.exe")
    iid = "11111111-1111-1111-1111-111111111111"
    env.srv.deletions.append({"instruction_id": iid, "deletion_request_id": "d1", "child_id": env.srv.child_id,
                              "scope": "ACTIVITY", "range_start": None, "range_end": "2030-01-01T00:00:00.000Z"})
    env.sync.heartbeat()
    assert env.store.count_pending_events() == 0 and iid in env.srv.confirmed


def test_revoked_device_forgets_everything(env):
    env.enroll()
    env.srv.revoked = True
    env.sync.step(env.mono + 100)
    assert not env.api.enrolled and not env.runner.enrolled and env.store.load_policy() is None


def test_refresh_token_rotation(env):
    env.enroll()
    old_refresh = env.api._secrets["refresh_token"]
    env.srv.now += timedelta(minutes=20)          # access token hết hạn phía server
    env.sync.heartbeat()
    assert env.api._secrets["refresh_token"] != old_refresh and not env.srv.revoked


# ------------------------------------------------------------------ yêu cầu của trẻ (NT3)
def test_child_requests_flow(env):
    env.enroll()
    r = env.ipc("requests", {"type": "more_time", "subject": None, "minutes": 15, "note": "Con làm bài"})
    assert r.status_code == 202
    assert env.ipc("requests", {"type": "wrong_block", "subject": "https://x.com/a", "minutes": None}).status_code == 400
    assert env.ipc("requests", {"type": "more_time", "minutes": 15, "extra": 1}).status_code == 400
    env.ipc("requests", {"type": "wrong_block", "subject": "m.Wikipedia.org", "minutes": None, "note": None})
    env.ipc("requests", {"type": "wrong_block", "subject": "scratch.exe", "minutes": None, "note": None})
    env.srv.supports_blocked_app = False       # server cũ (v1.8.0): báo ứng dụng được giữ lại, không báo trẻ bị từ chối
    env.sync.submit_child_requests()
    types = sorted((x["type"], x["domain"]) for x in env.srv.requests.values())
    assert types == [("ADDITIONAL_TIME", None), ("BLOCKED_SITE", "m.wikipedia.org")]
    held = env.store.list_child_requests(("held",))
    assert held and held[0]["subject"] == "scratch.exe"
    assert not [n for n in env.bridge.pop_notices() if n["type"] == "request_answered"]
    env.srv.supports_blocked_app = True        # server đã deploy v1.9.0: lần thử lại gửi được
    env.sync.submit_child_requests(retry_held=True)
    apps = [x for x in env.srv.requests.values() if x["type"] == "BLOCKED_APP"]
    assert len(apps) == 1 and apps[0]["executable"] == "scratch.exe"
    assert not env.store.list_child_requests(("held",))
    for req in env.srv.requests.values():
        if req["type"] == "BLOCKED_APP":
            continue
        req["status"] = "APPROVED" if req["type"] == "ADDITIONAL_TIME" else "REJECTED"
        req["decision_note"] = "Ok con" if req["type"] == "ADDITIONAL_TIME" else None
    env.sync.poll_child_requests()
    answers = {n["decision"] for n in env.bridge.pop_notices() if n["type"] == "request_answered"}
    assert answers == {"approved", "denied"}
    for _ in range(3):
        env.ipc("requests", {"type": "more_time", "minutes": 30})
    assert env.ipc("requests", {"type": "more_time", "minutes": 30}).status_code == 409


def test_ipc_token_required(env):
    assert env.ipc("heartbeat", {"windows_user": "BeAn"}, token="sai").status_code == 401
    assert env.http.post("/khac", headers={"X-OGK-Token": "tok"}).status_code == 404


def test_transparency_screen(env):
    env.enroll()
    env.srv.set_policy(weekday_quota_min=90)
    env.runner.record_event("app_stop", "minecraft.exe", 600)
    env.runner.record_event("domain_query", "youtube.com")
    env.runner.record_event("blocked_app", "game.exe")
    data = env.ipc("transparency").json()
    assert data["top_apps"][0] == {"name": "minecraft.exe", "used_sec": 600}
    assert data["top_domains"][0]["domain"] == "youtube.com" and data["blocked_count"] == 1
    change = data["rule_changes"][0]
    assert change["what"] == "Hạn mức ngày thường" and change["old"] == "120 phút" and change["new"] == "90 phút"
    assert change["at"].endswith("+07:00")


# ------------------------------------------------------------------ lọc web (F2)
def _filter(**content):
    srv = FakeServer()
    srv.content.update(content)
    import json, base64
    doc = json.loads(base64.b64decode(srv.signed_policy()["document"]))
    return DomainPolicyFilter(EffectivePolicy.from_document(doc, 1), internal_allow={"api.test"})


def test_domain_rules_precedence():
    f = _filter(categories={"EDUCATION": "ALLOW", "ENTERTAINMENT": "ALLOW", "SOCIAL_NETWORKING": "BLOCK",
                            "GAMING": "BLOCK", "AGE_INAPPROPRIATE": "BLOCK", "UNCLASSIFIED": "ALLOW"},
                domains=[{"action": "BLOCK", "domain": "example.org", "include_subdomains": True, "reason": "Bố mẹ chặn"},
                         {"action": "ALLOW", "domain": "vn.example-game.com", "include_subdomains": False, "reason": "Học"},
                         {"action": "BLOCK", "domain": "tongdai111.vn", "include_subdomains": True, "reason": "x"}])
    assert f.evaluate("a.b.example.org").action == "block"
    assert f.evaluate("example.org").action == "block"
    assert f.evaluate("www.example-game.com").action == "block"          # nhóm GAMING
    assert f.evaluate("vn.example-game.com").action == "allow"           # cho phép thắng chặn nhóm
    assert f.evaluate("m.facebook.com").reason.startswith("Trang thuộc nhóm bị chặn")
    assert f.evaluate("tongdai111.vn").action == "allow"                 # miễn chặn thắng mọi luật
    assert f.evaluate("hocmai.vn").action == "allow"
    assert f.evaluate("api.test").action == "allow"
    d = f.evaluate("www.google.com.vn")
    assert d.action == "safesearch" and d.safesearch_cname == "forcesafesearch.google.com"
    assert f.evaluate("dns.google").action == "block" and f.evaluate("use-application-dns.net").action == "block"


def test_unclassified_block():
    f = _filter(categories={"EDUCATION": "ALLOW", "ENTERTAINMENT": "ALLOW", "SOCIAL_NETWORKING": "ALLOW",
                            "GAMING": "ALLOW", "AGE_INAPPROPRIATE": "BLOCK", "UNCLASSIFIED": "BLOCK"})
    assert f.evaluate("random-site.net").action == "block"
    assert f.evaluate("hocmai.vn").action == "allow"


def test_registrable_domain():
    assert registrable_domain("m.youtube.com") == "youtube.com"
    assert registrable_domain("thpt-abc.hcm.edu.vn") == "hcm.edu.vn" or registrable_domain("thpt-abc.hcm.edu.vn").endswith("edu.vn")
    assert registrable_domain("news.bbc.co.uk") == "bbc.co.uk"


def test_dns_proxy_answers(monkeypatch):
    import dns_proxy

    f = _filter(domains=[{"action": "BLOCK", "domain": "example.org", "include_subdomains": True, "reason": "x"}])
    up = DNSRecord.question("forcesafesearch.google.com").reply()
    from dnslib import RR, A
    up.add_answer(RR("forcesafesearch.google.com", QTYPE.A, rdata=A("216.239.38.120"), ttl=60))
    monkeypatch.setattr(dns_proxy, "forward", lambda q, ups, timeout=2.5: up.pack())
    proxy = LocalDNSProxy(f.evaluate, ["1.1.1.1"])
    r = DNSRecord.parse(proxy.handle(DNSRecord.question("www.example.org").pack()))
    assert r.header.rcode == RCODE.NXDOMAIN
    r = DNSRecord.parse(proxy.handle(DNSRecord.question("www.google.com").pack()))
    assert str(r.rr[0].rdata) == "forcesafesearch.google.com." and str(r.rr[1].rdata) == "216.239.38.120"


def test_runner_dns_block_notifies_and_logs(env):
    env.enroll()
    env.srv.set_policy(domains=[{"action": "BLOCK", "domain": "example-game.com", "include_subdomains": True,
                                 "reason": "Chơi game sau giờ học"}], schedule_slots="1" * 336)
    env.sync.heartbeat()
    env.advance(2)
    env.bridge.pop_notices()
    assert env.runner.evaluate_domain("www.example-game.com").action == "block"
    env.runner.evaluate_domain("www.example-game.com")
    notes = env.bridge.pop_notices()
    assert len(notes) == 1 and notes[0]["reason"] == "Chơi game sau giờ học" and notes[0]["subject"] == "example-game.com"
    types = [e["type"] for e in env.store.get_pending_events(100)]
    assert types.count("blocked_domain") == 1


def test_app_rules_by_hash_survive_rename(tmp_path):
    from app_blocker import AppBlocker, compute_sha256
    exe = tmp_path / "notepad.exe"
    exe.write_bytes(b"MZ fake notepad")
    renamed = tmp_path / "game.exe"
    renamed.write_bytes(exe.read_bytes())
    p = EffectivePolicy()
    from policy import AppRule
    p.app_rules = [AppRule("BLOCK", "SHA256", compute_sha256(str(exe)), "Bố mẹ chặn Notepad")]
    b = AppBlocker(p)
    d = b.evaluate("game.exe", str(renamed))
    assert d.action == "block" and d.matched_by == "sha256"
    p.app_rules.append(AppRule("ALLOW", "EXE_NAME", "game.exe", "ok"))
    b.set_policy(p)
    assert b.evaluate("game.exe", str(renamed)).action == "allow"
    assert b.evaluate("explorer.exe", None).action == "allow"


def test_dns_udp_survives_connection_reset():
    """Windows báo lỗi 10054 khi máy khách đã đóng cổng: proxy phải nghe tiếp, không được dừng."""
    proxy = LocalDNSProxy(lambda q: None, ["1.1.1.1"])
    answered = []
    proxy._answer_udp = lambda sock, data, addr: answered.append(data)

    class FakeSock:
        calls = 0

        def recvfrom(self, n):
            FakeSock.calls += 1
            if FakeSock.calls == 1:
                raise ConnectionResetError(10054, "reset")
            if FakeSock.calls == 2:
                return b"q", ("127.0.0.1", 5000)
            proxy._stop.set()
            raise OSError("closed")

    import threading as _th
    real = _th.Thread

    class Inline:
        def __init__(self, target, args=(), daemon=None):
            self.t, self.a = target, args

        def start(self):
            self.t(*self.a)

    import dns_proxy
    dns_proxy.threading.Thread = Inline
    try:
        proxy._serve_udp(FakeSock())
    finally:
        dns_proxy.threading.Thread = real
    assert answered == [b"q"]


def test_event_subject_matches_server_rules():
    """Subject phải là tên miền gốc theo hậu tố ICANN như server, nếu không server trả INVALID_SUBJECT."""
    from domain_filter import is_reportable_subject, registrable_domain
    assert registrable_domain("x.trafficmanager.net") == "trafficmanager.net"
    assert registrable_domain("abc.blob.core.windows.net") == "windows.net"
    assert registrable_domain("www.google.com.vn") == "google.com.vn"
    for ok in ("trafficmanager.net", "google.com.vn", "example.com"):
        assert is_reportable_subject(ok)
    for bad in ("wpad.home", "router.lan", "_dns.example.com", "1.0.0.127.in-addr.arpa", "localhost", "10.0.0.1"):
        assert not is_reportable_subject(bad)


def test_config_reads_file_with_bom(tmp_path):
    """install.ps1 chạy bằng PowerShell 5.1 có thể ghi agent_config.json kèm BOM: vẫn phải đọc được."""
    from config import load_config
    p = tmp_path / "agent_config.json"
    p.write_bytes(b"\xef\xbb\xbf" + b'{"child_windows_user": "BeAn"}')
    assert load_config(p).child_windows_user == "BeAn"


def test_refresh_session_clears_stale_lock(monkeypatch):
    """Sự kiện "khóa" từ phiên khác không được làm máy trẻ ngừng đếm giờ mãi: mỗi nhịp đọc lại từ Windows."""
    import agent_core
    import win_platform

    class R:
        def __init__(self):
            self.calls = []

        def set_session_state(self, user=None, locked=None):
            self.calls.append((user, locked))

    core = agent_core.AgentCore.__new__(agent_core.AgentCore)
    core.runner = R()
    monkeypatch.setattr(win_platform, "active_console_user", lambda: "BeAn")
    monkeypatch.setattr(win_platform, "console_session_locked", lambda: False)
    core.refresh_session()
    assert core.runner.calls[-1] == ("BeAn", False)
    monkeypatch.setattr(win_platform, "console_session_locked", lambda: None)
    core.refresh_session()
    assert core.runner.calls[-1] == ("BeAn", None)


def test_warning_not_lost_while_inactive(env):
    """Mốc cảnh báo vượt qua lúc trẻ không dùng máy (khóa màn hình) thì báo khi trẻ quay lại, không mất."""
    env.enroll()
    env.srv.set_policy(weekday_quota_min=6, weekend_quota_min=6, schedule_slots="1" * 336)
    env.sync.heartbeat()
    env.advance(30)
    env.bridge.pop_notices()                       # bỏ cảnh báo 10 phút (quota chỉ 6 phút)
    env.advance(65)                                # vượt mốc 5 phút khi đang dùng -> có cảnh báo
    assert "quota_warning" in [n["type"] for n in env.bridge.pop_notices()]
    env.runner.set_session_state(locked=True)
    env.advance(200)                               # khóa máy: không đếm, không báo
    assert "quota_warning" not in [n["type"] for n in env.bridge.pop_notices()]
    env.runner.set_session_state(locked=False)
    env.advance(220)                               # quay lại dùng, vượt mốc 1 phút -> có cảnh báo
    assert "quota_warning" in [n["type"] for n in env.bridge.pop_notices()]


def test_background_account_tray_ignored(env):
    """Tray của tài khoản chạy ngầm (Admin) không được làm Service ngừng đếm hay lấy mất thông báo của trẻ."""
    env.enroll()
    env.srv.set_policy(schedule_slots="1" * 336)
    env.sync.heartbeat()
    env.runner.set_session_state(user="BeAn")
    env.runner.notify({"type": "quota_warning", "remaining_sec": 300})
    other = env.ipc("heartbeat", {"windows_user": "Admin", "idle_sec": 9999}).json()
    assert other["notices"] == [] and other["applies_to_this_user"] is False
    assert env.runner.tray_idle_sec != 9999
    mine = env.ipc("heartbeat", {"windows_user": "BeAn", "idle_sec": 0}).json()
    assert [n["type"] for n in mine["notices"]] == ["quota_warning"]


def test_clock_rollback_detected_and_logged(tmp_path):
    """Lùi giờ Windows 3 giờ: ghi nhận một lần (nhật ký + kv), không đổi hạn mức."""
    import agent_core
    from db_cache import LocalCacheDB

    class FakeClock:
        skew = -3 * 3600.0

        def wall_skew_sec(self):
            return self.skew

        def now(self):
            return datetime(2026, 12, 20, tzinfo=timezone.utc)

    core = agent_core.AgentCore.__new__(agent_core.AgentCore)
    core.store = LocalCacheDB(tmp_path / "c.db")
    core.clock = FakeClock()
    core._clock_tampered = False
    core.check_clock()
    core.check_clock()                          # vẫn lệch: không ghi thêm
    assert len(core.store.kv_get("clock_tamper_log")) == 1
    assert core.store.kv_get("clock_tamper_log")[0]["skew_sec"] == -10800
    core.clock.skew = 1.0
    core.check_clock()
    assert core._clock_tampered is False


def test_process_watcher_counts_app_once_by_name(monkeypatch):
    """Nhiều tiến trình cùng tên (Edge) chỉ tính một lần; chỉ đóng sổ khi tiến trình cuối cùng tắt."""
    import app_blocker
    from app_blocker import ProcessWatcher

    class P:
        def __init__(self, pid, name, user="PC\\BeAn"):
            self.info = {"pid": pid, "name": name, "exe": None, "username": user}

    procs = []
    monkeypatch.setattr(app_blocker.psutil, "process_iter", lambda attrs: list(procs))

    class NoBlock:
        def evaluate(self, name, exe):
            return type("D", (), {"action": "allow"})()

    w = ProcessWatcher(NoBlock())
    procs[:] = [P(1, "msedge.exe"), P(2, "msedge.exe"), P(3, "msedge.exe"), P(9, "code.exe", "PC\\Admin")]
    r = w.scan(0.0, "BeAn", enforce=True)
    assert r["started"] == ["msedge.exe"]          # không tính tiến trình của tài khoản khác
    procs[:] = [P(2, "msedge.exe")]
    r = w.scan(60.0, "BeAn", enforce=True)
    assert r["stopped"] == []                       # còn một tiến trình Edge
    procs[:] = []
    r = w.scan(100.0, "BeAn", enforce=True)
    assert r["stopped"] == [{"name": "msedge.exe", "duration_sec": 100}]
    assert w.stop_all(200.0) == []


def test_process_watcher_no_tracking_while_child_not_using(monkeypatch):
    """Máy khóa hoặc con không ngồi máy: vẫn chặn được nhưng không tính thời lượng ứng dụng."""
    import app_blocker
    from app_blocker import ProcessWatcher

    class P:
        def __init__(self, pid, name):
            self.info = {"pid": pid, "name": name, "exe": None, "username": "PC\\BeAn"}

    procs = [P(1, "onedrivestandalone.exe")]
    monkeypatch.setattr(app_blocker.psutil, "process_iter", lambda attrs: list(procs))

    class NoBlock:
        def evaluate(self, name, exe):
            return type("D", (), {"action": "allow"})()

    w = ProcessWatcher(NoBlock())
    r = w.scan(0.0, "BeAn", enforce=True, track=False)
    assert r["started"] == [] and r["stopped"] == []
    r = w.scan(3600.0, "BeAn", enforce=True, track=True)    # con mở khóa, bắt đầu tính từ đây
    assert r["started"] == ["onedrivestandalone.exe"]
    assert w.stop_all(3660.0) == [{"name": "onedrivestandalone.exe", "duration_sec": 60}]


def test_day_summary_hides_background_processes(tmp_path):
    """Màn hình của trẻ không hiện tiến trình nền, kể cả số liệu đã ghi trước bản sửa."""
    from db_cache import LocalCacheDB
    db = LocalCacheDB(tmp_path / "c.db")
    for name, sec in (("shellhost.exe", 1380), ("mspaint.exe", 120), ("ogktray.exe", 50000)):
        db.enqueue_event({"ts": "2026-12-21T06:00:00.000Z", "device_id": "d", "child_id": "c",
                          "type": "app_stop", "subject": name, "duration_sec": sec, "policy_id": "p"}, "2026-12-21")
    names = [a["name"] for a in db.day_summary("2026-12-21")["top_apps"]]
    assert names == ["mspaint.exe"]


def test_day_summary_hides_drivers_seen_on_real_machine(tmp_path):
    """Driver Realtek/Brother/Intel và copilotapp không hiện trong 'Hôm nay con đã dùng gì' (khớp Dashboard)."""
    from db_cache import LocalCacheDB
    db = LocalCacheDB(tmp_path / "c.db")
    for name, sec in (("rtkauduservice64.exe", 9000), ("brlogrx.exe", 9000), ("copilotapp.exe", 9000),
                      ("intelgraphicssoftware.exe", 9000), ("msedge.exe", 8000), ("calculatorapp.exe", 600)):
        db.enqueue_event({"ts": "2026-12-21T06:00:00.000Z", "device_id": "d", "child_id": "c",
                          "type": "app_stop", "subject": name, "duration_sec": sec, "policy_id": "p"}, "2026-12-21")
    names = [a["name"] for a in db.day_summary("2026-12-21")["top_apps"]]
    assert names == ["msedge.exe", "calculatorapp.exe"]
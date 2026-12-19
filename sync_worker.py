"""Luồng đồng bộ với OGK-Server (agent-sync-protocol, Contract Pack v1.8.0).

- Heartbeat mỗi 60 giây: trạng thái, số giây đã dùng hôm nay (usage) và các ngày chưa báo (usage_backfill).
  Response mang server_time (neo đồng hồ tin cậy), sync_required, lệnh chờ và lệnh xóa dữ liệu.
- Chính sách: GET /device/policy (ETag), verify Ed25519, chỉ áp khi revision mới hơn.
- Sự kiện: gửi theo lô (<= 100 sự kiện, mỗi 5 phút hoặc khi vừa có mạng lại), event_id cố định nên gửi lại an toàn.
- Lệnh khẩn: chống trùng theo command_id (lưu bền), kiểm hạn theo giờ server, ack + result.
- Lệnh xóa dữ liệu: xóa cục bộ rồi xác nhận.
- Yêu cầu của trẻ: gửi lên /child-view/requests, hỏi lại quyết định của phụ huynh mỗi 60 giây.
- Lỗi mạng: backoff 5 giây x 2^n (tối đa 5 phút); có mạng lại thì reset backoff và gửi heartbeat ngay.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid

from config import AGENT_VERSION
from db_cache import LocalCacheDB, utc_now_iso
from device_api import ApiError, DeviceApi, DeviceRevoked, NetworkError, NotEnrolled
from domain_filter import normalize_domain
from policy import EffectivePolicy, PolicyRejected, verify_signed_policy
from service_runner import AgentRunner
from time_tracker import iso_z, parse_ts

log = logging.getLogger("ogk.sync")

HEARTBEAT_SEC = 60
EVENT_UPLOAD_SEC = 300
EVENT_BATCH_MAX = 100
REQUEST_POLL_SEC = 60


def load_cached_policy(store: LocalCacheDB, api: DeviceApi) -> EffectivePolicy | None:
    """Khởi động lại: dùng bản chính sách đã ký đã lưu, verify lại trước khi tin."""
    row = store.load_policy()
    if not row or not api.public_key or not api.device_id:
        return None
    try:
        _, doc = verify_signed_policy(
            {"document": row["document_b64"], "signature": row["signature_b64"],
             "effective_revision": row["revision"], "signing_key_id": row["signing_key_id"]},
            api.public_key, api.device_id, applied_revision=-1)
        return EffectivePolicy.from_document(doc, row["revision"])
    except (PolicyRejected, ValueError, KeyError) as exc:
        log.warning("Chính sách đã lưu không hợp lệ, bỏ qua: %s", exc)
        return None


class ServerSync:
    def __init__(self, api: DeviceApi, runner: AgentRunner, store: LocalCacheDB, on_policy_applied=None):
        self.api = api
        self.runner = runner
        self.store = store
        self.on_policy_applied = on_policy_applied   # ví dụ: xóa cache DNS của Windows
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_hb = 0.0
        self._last_upload = 0.0
        self._last_req_poll = 0.0
        self._last_purge = 0.0
        self._backoff_n = 0
        self._retry_at = 0.0
        self._batch_max = EVENT_BATCH_MAX
        self._just_reconnected = True
        self.online = False

    # ------------------------------------------------------------ vòng đời
    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="ogk-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=5)

    def wake(self) -> None:
        """Gọi khi có việc gấp (vừa ghép đôi, có yêu cầu mới của trẻ, WebSocket báo chính sách mới)."""
        self._next_hb = 0.0
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.step()
            except Exception:
                # Lỗi bất ngờ (ví dụ server đổi định dạng) không được làm chết luồng đồng bộ.
                log.exception("Lỗi không mong đợi trong luồng đồng bộ")
                self._retry_at = time.monotonic() + 30
            self._wake.wait(timeout=1.0)
            self._wake.clear()

    # ----------------------------------------------------------- một bước
    def step(self, mono: float | None = None) -> None:
        mono = time.monotonic() if mono is None else mono
        if not self.api.enrolled:
            return
        if mono < self._retry_at:
            return
        try:
            if mono >= self._next_hb:
                self.heartbeat()
                self._next_hb = mono + HEARTBEAT_SEC
            pending = self.store.count_pending_events()
            if pending and (pending >= self._batch_max or self._just_reconnected
                            or mono - self._last_upload >= EVENT_UPLOAD_SEC):
                self.upload_events()
                self._last_upload = mono
            self.report_commands()
            self.submit_child_requests()
            if mono - self._last_req_poll >= REQUEST_POLL_SEC:
                self.poll_child_requests()
                self._last_req_poll = mono
            if mono - self._last_purge >= 3600:
                self.store.purge_old_events()
                self._last_purge = mono
            self._backoff_n = 0
            self._just_reconnected = False
            self.online = True
        except DeviceRevoked:
            self.handle_revoked()
        except NotEnrolled:
            return
        except (NetworkError, ApiError) as exc:
            if isinstance(exc, ApiError) and exc.status < 500 and exc.status != 429:
                log.warning("Lỗi API: %s", exc)
                self._next_hb = mono + HEARTBEAT_SEC
                return
            self.online = False
            self._just_reconnected = True
            delay = exc.retry_after if isinstance(exc, ApiError) and exc.retry_after else min(300, 5 * 2 ** self._backoff_n)
            self._backoff_n += 1
            self._retry_at = mono + delay
            self._next_hb = 0.0     # có mạng lại thì gửi heartbeat ngay (v1.4.0)
            log.info("Mất kết nối server (%s), thử lại sau %.0f giây", exc, delay)

    # ------------------------------------------------------------ heartbeat
    def heartbeat(self) -> dict:
        usage = self.runner.usage_today()
        backfill = self.store.unreported_usage(before_date=usage["local_date"])
        body = {
            "applied_effective_revision": int(self.runner.policy.revision),
            "state": self.runner.heartbeat_state(),
            "agent_version": AGENT_VERSION,
            "usage": usage,
        }
        if backfill:
            body["usage_backfill"] = backfill
        try:
            res = self.api.heartbeat(body)
        except ApiError as exc:
            if exc.status != 422:
                raise
            body = self._fix_heartbeat(body, exc)
            res = self.api.heartbeat(body)

        self.runner.clock.anchor(res["server_time"])
        self.store.mark_usage_reported([body["usage"], *body.get("usage_backfill", [])])

        if res.get("sync_required") or int(res.get("latest_effective_revision", 0)) > self.runner.policy.revision:
            self.sync_policy()
        for cmd in res.get("commands", []):
            self.handle_command(cmd)
        for di in res.get("deletion_instructions", []):
            self.handle_deletion(di)
        return res

    @staticmethod
    def _fix_heartbeat(body: dict, exc: ApiError) -> dict:
        """422: bỏ các mục usage_backfill bị nêu tên; usage hôm nay thì kẹp 0..86400 (không giảm bộ đếm cục bộ)."""
        fields_ = [d.get("field", "") for d in exc.body.get("error", {}).get("details", [])]
        bad_idx = set()
        for f in fields_:
            if f.startswith("usage_backfill"):
                try:
                    bad_idx.add(int(f.split("[", 1)[1].split("]", 1)[0]))
                except (IndexError, ValueError):
                    bad_idx = set(range(len(body.get("usage_backfill", []))))
        if "usage_backfill" in body:
            body["usage_backfill"] = [u for i, u in enumerate(body["usage_backfill"]) if i not in bad_idx]
            if not body["usage_backfill"]:
                body.pop("usage_backfill")
        body["usage"]["used_sec"] = max(0, min(86400, int(body["usage"]["used_sec"])))
        return body

    # ------------------------------------------------------------ chính sách
    def sync_policy(self) -> bool:
        status, signed, etag = self.api.get_policy(self.store.kv_get("policy_etag"))
        if status == 304 or not signed:
            return False
        doc = None
        try:
            _, doc = verify_signed_policy(signed, self.api.public_key, self.api.device_id,
                                          applied_revision=self.runner.policy.revision)
            policy = EffectivePolicy.from_document(doc, signed["effective_revision"])
        except (PolicyRejected, KeyError, TypeError, ValueError) as exc:
            log.warning("Từ chối chính sách: %s", exc)
            if not isinstance(exc, PolicyRejected):
                # Chữ ký đúng nhưng không đọc được nội dung: ghi các khóa cấp 1 để đối chiếu Contract Pack.
                log.warning("Các khóa trong tài liệu chính sách: %s", sorted(doc) if isinstance(doc, dict) else "?")
            return False
        self.store.save_policy(signed["effective_revision"], signed["document"], signed["signature"],
                               signed.get("signing_key_id"))
        if etag:
            self.store.kv_set("policy_etag", etag)
        self.runner.apply_policy(policy)
        log.info("Đã áp chính sách revision %s", policy.revision)
        if self.on_policy_applied:
            try:
                self.on_policy_applied()
            except Exception:
                log.exception("on_policy_applied lỗi")
        return True

    # --------------------------------------------------------------- sự kiện
    def upload_events(self) -> None:
        while True:
            pending = self.store.get_pending_events(self._batch_max)
            if not pending:
                return
            batch = {"batch_id": str(uuid.uuid4()), "events": [
                {"event_id": e["event_id"], "event": {k: e[k] for k in
                 ("ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id")}}
                for e in pending]}
            try:
                res = self.api.upload_events(batch)
            except ApiError as exc:
                if exc.status == 413 and self._batch_max > 1:
                    self._batch_max = max(1, self._batch_max // 2)
                    continue
                if exc.status == 422:
                    # Lô sai dạng là lỗi lập trình; bỏ lô để không kẹt hàng đợi mãi.
                    log.error("MALFORMED_BATCH, bỏ %d sự kiện", len(pending))
                    self.store.drop_events([e["event_id"] for e in pending])
                    return
                raise
            sent, dropped = [], []
            for r in res.get("results", []):
                if r["outcome"] in ("ACCEPTED", "DUPLICATE"):
                    sent.append(r["event_id"])
                else:   # DISCARDED (quá 90 ngày, khoảng đã xóa) hoặc REJECTED: xóa cục bộ, không gửi lại
                    dropped.append(r["event_id"])
                    if r["outcome"] == "REJECTED":
                        log.warning("Sự kiện bị từ chối: %s", r.get("reason"))
            self.store.mark_events_sent(sent)
            self.store.drop_events(dropped)
            self._batch_max = EVENT_BATCH_MAX
            if len(pending) < EVENT_BATCH_MAX:
                return

    # ------------------------------------------------------------- lệnh khẩn
    def handle_command(self, cmd: dict, server_now=None) -> None:
        cid = cmd["command_id"]
        done = self.store.get_command(cid)
        if done:
            # Đã làm rồi (lệnh tới lại do kết nối lại / heartbeat mất phản hồi): không làm lần hai,
            # chỉ gửi lại kết quả cũ vì server vẫn liệt kê nghĩa là chưa nhận được.
            try:
                self.api.report_command(cid, done["outcome"], done["executed_at"], done["failure_code"])
            except ApiError:
                pass
            return
        now = server_now or self.runner.clock.now()
        try:
            self.api.ack_command(cid)
        except (ApiError, NetworkError):
            pass
        if parse_ts(cmd["expires_at"]) <= now:
            outcome, code = "FAILED", "EXPIRED_ON_DEVICE"
        else:
            try:
                outcome, code = self.runner.execute_command(cmd["type"], cmd.get("grant_minutes"))
            except Exception:
                log.exception("Thực thi lệnh lỗi")
                outcome, code = "FAILED", "ENFORCEMENT_ERROR"
        self.store.record_command(cid, cmd.get("seq"), cmd["type"], outcome, code, iso_z(now))
        self.report_commands()

    def report_commands(self) -> None:
        for c in self.store.unreported_commands():
            try:
                self.api.report_command(c["command_id"], c["outcome"], c["executed_at"], c["failure_code"])
                self.store.mark_command_reported(c["command_id"])
            except ApiError as exc:
                if exc.status in (404, 409, 422):
                    self.store.mark_command_reported(c["command_id"])   # server không nhận nữa: thôi gửi
                else:
                    raise

    def cancel_command(self, command_id: str, reason: str) -> None:
        """WebSocket command.cancelled: ghi nhận để không thực hiện nếu lệnh tới lại."""
        if not self.store.get_command(command_id):
            code = "SUPERSEDED_ON_DEVICE" if reason == "SUPERSEDED" else "EXPIRED_ON_DEVICE"
            self.store.record_command(command_id, None, "CANCELLED", "FAILED", code, utc_now_iso())
            self.store.mark_command_reported(command_id)

    # ------------------------------------------------------------- xóa dữ liệu
    def handle_deletion(self, di: dict) -> None:
        iid = di["instruction_id"]
        done = self.store.deletion_done(iid)
        if not done:
            scope = di.get("scope")
            if scope == "ACTIVITY":
                n = self.store.delete_events_in_range(di["child_id"], di.get("range_start"), di["range_end"])
                today = self.runner.tracker.local_date(self.runner.clock.now())
                end_local = self.runner.tracker.local_date(parse_ts(di["range_end"]))
                self.store.delete_usage_before(end_local, keep_date=today)
                log.info("Đã xóa %d sự kiện theo yêu cầu của phụ huynh", n)
            else:
                # CHILD hoặc giá trị lạ: coi như trẻ bị xóa - dừng thực thi, xóa sạch (fail-safe theo contract).
                self.store.wipe_all(keep_deletions=True)
                self.runner.wipe()
                self.store.kv_set("child_deleted", True)
            deleted_at = utc_now_iso()
            self.store.record_deletion(iid, deleted_at)
            done = {"deleted_at": deleted_at, "confirmed": 0}
        if not done.get("confirmed"):
            self.api.confirm_deletion(iid, done["deleted_at"])
            self.store.mark_deletion_confirmed(iid)

    # ----------------------------------------------------------- thu hồi máy
    def handle_revoked(self) -> None:
        log.warning("Thiết bị đã bị phụ huynh thu hồi/gỡ: xóa trạng thái cục bộ")
        self.store.wipe_all()
        self.api.forget_identity()
        self.runner.wipe()
        self.store.kv_set("revoked_notice", True)
        self.runner.notify({"type": "locked", "reason": "device_revoked"})

    # -------------------------------------------------------- yêu cầu của trẻ
    def submit_child_requests(self) -> None:
        if self.store.kv_get("child_deleted"):
            return
        for r in self.store.list_child_requests(("queued",)):
            if r["type"] == "more_time":
                body = {"type": "ADDITIONAL_TIME"}
            elif r["subject"] and not r["subject"].endswith(".exe"):
                body = {"type": "BLOCKED_SITE", "domain": normalize_domain(r["subject"])}
            else:
                # Server v1.8.0 chưa có BLOCKED_APP: giữ lại, không gửi được.
                self.store.update_child_request(r["local_id"], status="held")
                continue
            try:
                res = self.api.child_view_create_request(body, r["idempotency_key"])
                self.store.update_child_request(r["local_id"], status="submitted", server_id=res.get("id"))
            except ApiError as exc:
                if exc.status in (409, 422):
                    self.store.update_child_request(r["local_id"], status="denied",
                                                    decision_note=_REQUEST_ERRORS.get(exc.code, "Chưa gửi được yêu cầu"))
                    self._notify_answer(r["local_id"], "denied", _REQUEST_ERRORS.get(exc.code), set_by="system_safety")
                else:
                    raise

    def poll_child_requests(self) -> None:
        open_reqs = {r["server_id"]: r for r in self.store.list_child_requests(("submitted",)) if r["server_id"]}
        if not open_reqs:
            return
        for item in self.api.child_view_requests():
            local = open_reqs.get(item.get("id"))
            if not local:
                continue
            decision = {"APPROVED": "approved", "REJECTED": "denied", "EXPIRED": "expired"}.get(item.get("status"))
            if decision:
                self.store.update_child_request(local["local_id"], status=decision,
                                                decision_note=item.get("decision_note"), notified=1)
                self._notify_answer(local["local_id"], decision, item.get("decision_note"))

    def _notify_answer(self, local_id: str, decision: str, note: str | None, set_by: str = "parent") -> None:
        self.runner.notify({"type": "request_answered", "request_id": local_id, "decision": decision,
                            "reason": note, "set_by": set_by})


_REQUEST_ERRORS = {
    "TOO_MANY_PENDING_REQUESTS": "Con đang có 3 yêu cầu loại này chờ bố mẹ xem",
    "VALIDATION_FAILED": "Tên trang web không hợp lệ",
}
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
        self.ws = None              # WsClient (ws_client.py) khi đã bật
        self.lock = threading.RLock()   # luồng REST và luồng WebSocket dùng chung trạng thái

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

    def ws_connected(self) -> bool:
        return bool(self.ws is not None and self.ws.connected)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                with self.lock:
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
            # Heartbeat REST chỉ là đường dự phòng khi WebSocket không kết nối (websocket-protocol §8)
            if mono >= self._next_hb and not self.ws_connected():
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
                self.submit_child_requests(retry_held=True)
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
    def heartbeat_body(self) -> dict:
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
        return body

    def heartbeat(self) -> dict:
        body = self.heartbeat_body()
        try:
            res = self.api.heartbeat(body)
        except ApiError as exc:
            if exc.status != 422:
                raise
            body = self._fix_heartbeat(body, exc)
            res = self.api.heartbeat(body)
        self.after_heartbeat(body, res)
        for cmd in sorted(res.get("commands", []), key=lambda c: c.get("seq") or 0):
            self.handle_command(cmd)
        for di in res.get("deletion_instructions", []):
            self.handle_deletion(di)
        return res

    def after_heartbeat(self, body: dict, res: dict) -> None:
        """Dùng chung cho heartbeat REST và heartbeat.ack của WebSocket."""
        self.runner.clock.anchor(res["server_time"])
        self.store.mark_usage_reported([body["usage"], *body.get("usage_backfill", [])])
        if res.get("sync_required") or int(res.get("latest_effective_revision", 0)) > self.runner.policy.revision:
            self.sync_policy()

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
    def handle_command(self, cmd: dict, server_now=None, ws=None) -> None:
        """websocket-protocol §6.4: (1) đã làm thì gửi lại kết quả cũ; (2) hết hạn theo giờ server thì FAILED
        EXPIRED_ON_DEVICE; (3) LOCK/UNLOCK có seq nhỏ hơn seq khóa/mở lớn nhất đã làm thì FAILED
        SUPERSEDED_ON_DEVICE; (4) còn lại: ack, thực hiện, gửi result. `ws` = WsClient nếu lệnh tới qua WebSocket."""
        cid = cmd["command_id"]
        done = self.store.get_command(cid)
        if done:
            self._send_result(cid, done["outcome"], done["executed_at"], done["failure_code"], ws)
            return
        now = server_now or self.runner.clock.now()
        seq = cmd.get("seq")
        lock_family = cmd["type"] in ("LOCK", "UNLOCK")
        max_seq = int(self.store.kv_get("lock_seq_max", 0) or 0)
        if parse_ts(cmd["expires_at"]) <= now:
            outcome, code = "FAILED", "EXPIRED_ON_DEVICE"
        elif lock_family and seq is not None and int(seq) < max_seq:
            outcome, code = "FAILED", "SUPERSEDED_ON_DEVICE"
        else:
            self._send_ack(cid, seq, ws)
            try:
                outcome, code = self.runner.execute_command(cmd["type"], cmd.get("grant_minutes"))
            except Exception:
                log.exception("Thực thi lệnh lỗi")
                outcome, code = "FAILED", "ENFORCEMENT_ERROR"
            if lock_family and outcome == "EXECUTED" and seq is not None:
                self.store.kv_set("lock_seq_max", max(max_seq, int(seq)))
        executed_at = iso_z(self.runner.clock.now())
        self.store.record_command(cid, seq, cmd["type"], outcome, code, executed_at)
        self._send_result(cid, outcome, executed_at, code, ws)

    def _send_ack(self, cid: str, seq, ws) -> None:
        try:
            if ws is not None:
                ws.send("command.ack", {"command_id": cid, "seq": seq})
            else:
                self.api.ack_command(cid)
        except Exception:
            pass   # ack không bắt buộc: result gửi thẳng cũng được

    def _send_result(self, cid: str, outcome: str, executed_at: str, code, ws) -> None:
        if ws is not None:
            try:
                ws.send("command.result", {"command_id": cid, "outcome": outcome, "executed_at": executed_at,
                                           "failure_code": code})
                self.store.mark_command_reported(cid)
                return
            except Exception:
                pass
        try:
            self.api.report_command(cid, outcome, executed_at, code)
            self.store.mark_command_reported(cid)
        except (ApiError, NetworkError):
            pass   # report_commands() sẽ gửi lại sau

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
    def handle_deletion(self, di: dict, ws=None) -> None:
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
            if ws is not None:
                ws.send("deletion.confirm", {"instruction_id": iid, "deleted_at": done["deleted_at"]})
            else:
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
    def submit_child_requests(self, retry_held: bool = False) -> None:
        """Gửi yêu cầu của trẻ lên server. Báo chặn nhầm ứng dụng là BLOCKED_APP (Contract Pack v1.9.0);
        server cũ chưa có loại này (422) thì giữ lại ('held') và thử lại mỗi phút, không báo trẻ là bị từ chối."""
        if self.store.kv_get("child_deleted"):
            return
        statuses = ("queued", "held") if retry_held else ("queued",)
        for r in self.store.list_child_requests(statuses):
            is_app = bool(r["subject"]) and r["subject"].endswith(".exe")
            if r["type"] == "more_time":
                body = {"type": "ADDITIONAL_TIME"}
            elif is_app:
                body = {"type": "BLOCKED_APP", "executable": r["subject"]}
            elif r["subject"]:
                body = {"type": "BLOCKED_SITE", "domain": normalize_domain(r["subject"])}
            else:
                continue
            try:
                res = self.api.child_view_create_request(body, r["idempotency_key"])
                self.store.update_child_request(r["local_id"], status="submitted", server_id=res.get("id"))
            except ApiError as exc:
                if is_app and exc.status == 422:
                    self.store.update_child_request(r["local_id"], status="held")
                elif exc.status in (409, 422):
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
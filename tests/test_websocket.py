"""Kiểm thử kênh WebSocket với một server WebSocket giả chạy trên 127.0.0.1 (websocket-protocol.md)."""
from __future__ import annotations

import json
import queue
import sys
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from websockets.sync.server import serve  # noqa: E402

from test_agent import Env  # noqa: E402
from fake_server import iso  # noqa: E402
from ws_client import WsClient  # noqa: E402


def frame(mtype, payload):
    return json.dumps({"type": mtype, "id": str(uuid.uuid4()), "ts": "2026-12-21T03:00:00.000Z", "payload": payload})


def wait_for(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.02)
    return False


def test_ws_hello_command_policy_and_revoke(tmp_path):
    env = Env(tmp_path)
    env.enroll()
    srv = env.srv
    received: "queue.Queue[dict]" = queue.Queue()
    script: "queue.Queue[tuple]" = queue.Queue()
    auth_headers = []

    def handler(ws):
        auth_headers.append(ws.request.headers.get("Authorization", ""))
        ws.send(frame("hello", {"device_id": srv.device_id, "server_time": iso(srv.now), "heartbeat_interval_sec": 60,
                                "token_expires_at": iso(srv.now + timedelta(minutes=15)),
                                "latest_effective_revision": srv.revision}))
        while True:
            try:
                raw = ws.recv(timeout=0.05)
                received.put(json.loads(raw))
            except TimeoutError:
                pass
            except Exception:
                return
            try:
                action = script.get_nowait()
            except queue.Empty:
                continue
            if action[0] == "send":
                ws.send(frame(action[1], action[2]))
            elif action[0] == "close":
                ws.close(code=action[1])
                return

    server = serve(handler, "127.0.0.1", 0)
    port = server.socket.getsockname()[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ws = WsClient(env.sync, f"ws://127.0.0.1:{port}/api/v1/device/ws")
    env.sync.ws = ws
    ws.start()
    try:
        assert wait_for(lambda: ws.connected)
        assert auth_headers[0].startswith("Bearer ")
        first = received.get(timeout=3)
        assert first["type"] == "heartbeat" and set(first) == {"type", "id", "ts", "payload"}   # gửi heartbeat ngay sau hello

        # Lệnh khóa tới qua WebSocket: ack rồi result EXECUTED, máy khóa
        cid = str(uuid.uuid4())
        script.put(("send", "command.deliver", {"command_id": cid, "seq": 5, "type": "LOCK", "grant_minutes": None,
                                                "created_at": iso(srv.now), "expires_at": iso(srv.now + timedelta(minutes=10)),
                                                "server_time": iso(srv.now)}))
        msgs = [received.get(timeout=3), received.get(timeout=3)]
        assert [m["type"] for m in msgs] == ["command.ack", "command.result"]
        assert msgs[1]["payload"]["outcome"] == "EXECUTED" and env.runner.command_locked

        # UNLOCK cũ hơn (seq 4) tới sau: SUPERSEDED_ON_DEVICE, vẫn khóa
        script.put(("send", "command.deliver", {"command_id": str(uuid.uuid4()), "seq": 4, "type": "UNLOCK",
                                                "grant_minutes": None, "created_at": iso(srv.now),
                                                "expires_at": iso(srv.now + timedelta(minutes=10)), "server_time": iso(srv.now)}))
        m = received.get(timeout=3)
        assert m["payload"]["failure_code"] == "SUPERSEDED_ON_DEVICE" and env.runner.command_locked

        # Phụ huynh đổi chính sách: policy.updated -> agent tải qua REST và áp ngay
        srv.set_policy(weekday_quota_min=45)
        script.put(("send", "policy.updated", {"effective_revision": srv.revision}))
        assert wait_for(lambda: env.runner.policy.quota.weekday_quota_min == 45)

        # Thu hồi máy: mã đóng 4403 -> xóa trạng thái
        script.put(("close", 4403))
        assert wait_for(lambda: not env.api.enrolled)
    finally:
        ws.stop()
        server.shutdown()
"""Server giả theo Contract Pack v1.8.0 (phần /device/** và /child-view/**), chạy trong bộ nhớ bằng
httpx.MockTransport. Chỉ dùng cho unit test; ký chính sách bằng Ed25519 giống server thật."""
from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def err(status, code, **extra):
    return httpx.Response(status, json={"error": {"code": code, "message": code, "request_id": "req-test", **extra}})


class FakeServer:
    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.pub_b64 = base64.b64encode(self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        self.now = datetime(2026, 12, 21, 3, 0, tzinfo=timezone.utc)   # 10:00 thứ Hai giờ VN
        self.codes = {"7K3M9QXR"}
        self.device_id = str(uuid.uuid4())
        self.child_id = str(uuid.uuid4())
        self.policy_id = str(uuid.uuid4())
        self.revision = 1
        self.content = {
            "weekday_quota_min": 120, "weekend_quota_min": 180,
            "schedule_slots": "0" * 12 + "1" * 32 + "0" * 4,
            "safesearch_enabled": True,
            "categories": {"EDUCATION": "ALLOW", "ENTERTAINMENT": "ALLOW", "SOCIAL_NETWORKING": "ALLOW",
                           "GAMING": "ALLOW", "AGE_INAPPROPRIATE": "BLOCK", "UNCLASSIFIED": "ALLOW"},
            "applications": [], "domains": [],
        }
        self.content["schedule_slots"] *= 7
        self.tamper_next_policy = False
        self.access = {}
        self.refresh = {}
        self.revoked = False
        self.commands: list[dict] = []
        self.results: dict[str, dict] = {}
        self.acks: set[str] = set()
        self.deletions: list[dict] = []
        self.confirmed: dict[str, str] = {}
        self.events: dict[str, dict] = {}
        self.heartbeats: list[dict] = []
        self.requests: dict[str, dict] = {}
        self.history: list[dict] = []
        self.calls: list[str] = []
        self.supports_blocked_app = True     # False = server v1.8.0 (chưa có BLOCKED_APP)

    # ------------------------------------------------------------ helpers
    def set_policy(self, **changes):
        old = json.loads(json.dumps(self.content))
        self.content.update(changes)
        self.revision += 1
        self.history.insert(0, {"id": str(uuid.uuid4()), "action": "POLICY_PUBLISHED", "policy_id": self.policy_id,
                                "actor_role": "PARENT", "occurred_at": iso(self.now),
                                "previous_value": old, "new_value": json.loads(json.dumps(self.content))})

    def add_command(self, ctype, minutes=None, expires_in=600):
        c = {"command_id": str(uuid.uuid4()), "seq": len(self.commands) + 1, "type": ctype,
             "grant_minutes": minutes, "created_at": iso(self.now), "expires_at": iso(self.now + timedelta(seconds=expires_in))}
        self.commands.append(c)
        return c

    def document(self):
        """Tài liệu chính sách đúng schema ogk.policy/1 (agent-sync-protocol §5)."""
        c = self.content
        lists = {"GAMING": ["example-game.com"], "EDUCATION": ["hocmai.vn"], "SOCIAL_NETWORKING": ["facebook.com"],
                 "ENTERTAINMENT": ["youtube.com"], "AGE_INAPPROPRIATE": ["adult.example.test"], "UNCLASSIFIED": []}
        return {
            "schema": "ogk.policy/1", "device_id": self.device_id, "child_id": self.child_id,
            "effective_revision": self.revision,
            "source": {"policy_id": self.policy_id, "scope": "CHILD", "version": self.revision},
            "classification_revision": 1, "exemption_revision": 1, "issued_at": iso(self.now),
            "time_zone": "Asia/Ho_Chi_Minh",
            "screen_time": {"weekday_quota_min": c["weekday_quota_min"], "weekend_quota_min": c["weekend_quota_min"],
                            "warning_thresholds_min": [10, 5, 1], "grace_period_sec": 60,
                            "schedule_slots": c["schedule_slots"]},
            "applications": c["applications"], "domains": c["domains"],
            "categories": {k: {"action": v, "domains": lists[k]} for k, v in c["categories"].items()},
            "safesearch_enabled": c["safesearch_enabled"],
            "exemptions": [{"kind": "DOMAIN", "value": "tongdai111.vn", "include_subdomains": True, "purpose": "EMERGENCY"}],
            "precedence": ["EXEMPTION", "LOCK_COMMAND", "SCHEDULE_OR_QUOTA", "ALLOW_RULE", "BLOCK_RULE",
                           "CATEGORY_BLOCK", "DEFAULT_ALLOW"],
        }

    def signed_policy(self):
        raw = json.dumps(self.document(), separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode()
        sig = self.key.sign(raw)
        if self.tamper_next_policy:
            raw = raw.replace(b'"weekday_quota_min":', b'"weekday_quota_min":9', 1)
            self.tamper_next_policy = False
        return {"document": base64.b64encode(raw).decode(), "signature": base64.b64encode(sig).decode(),
                "signing_key_id": "k1", "effective_revision": self.revision}

    def _tokens(self):
        a, r = str(uuid.uuid4()), str(uuid.uuid4())
        self.access[a] = self.now + timedelta(minutes=15)
        self.refresh[r] = True
        return {"access_token": a, "access_expires_at": iso(self.now + timedelta(minutes=15)),
                "refresh_token": r, "refresh_expires_at": iso(self.now + timedelta(days=90)), "server_time": iso(self.now)}

    def _device_auth(self, req):
        if self.revoked:
            return err(403, "DEVICE_REVOKED")
        tok = req.headers.get("Authorization", "")[7:]
        exp = self.access.get(tok)
        if exp is None:
            return err(401, "TOKEN_INVALID")
        if exp < self.now:
            return err(401, "TOKEN_EXPIRED")
        return None

    # ------------------------------------------------------------ router
    def handler(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path.replace("/api/v1", "")
        self.calls.append(f"{req.method} {path}")
        body = json.loads(req.content) if req.content else {}
        if path == "/device/enrollments":
            code = body["pairing_code"].replace("-", "").upper()
            if set(body) != {"pairing_code", "device_fingerprint", "device_name", "agent_version", "os_version"}:
                return err(422, "VALIDATION_FAILED")
            if code not in self.codes:
                return err(400, "PAIRING_CODE_INVALID")
            self.codes.discard(code)
            return httpx.Response(201, json={**self._tokens(), "device_id": self.device_id, "child_id": self.child_id,
                                             "policy_signing_public_key": self.pub_b64, "signing_key_id": "k1",
                                             "heartbeat_interval_sec": 60})
        if path == "/device/tokens/refresh":
            if self.revoked:
                return err(403, "DEVICE_REVOKED")
            if not self.refresh.pop(body.get("refresh_token"), None):
                self.revoked = True
                return err(401, "REFRESH_REUSED")
            return httpx.Response(200, json=self._tokens())
        if path.startswith("/device/"):
            bad = self._device_auth(req)
            if bad:
                return bad
            if path == "/device/heartbeats":
                self.heartbeats.append(body)
                open_cmds = [c for c in self.commands if c["command_id"] not in self.results]
                open_del = [d for d in self.deletions if d["instruction_id"] not in self.confirmed]
                return httpx.Response(200, json={
                    "server_time": iso(self.now), "sync_required": body["applied_effective_revision"] < self.revision,
                    "latest_effective_revision": self.revision, "commands": open_cmds,
                    "deletion_instructions": open_del, "next_heartbeat_sec": 60})
            if path == "/device/policy":
                if req.headers.get("If-None-Match") == f'"rev-{self.revision}"':
                    return httpx.Response(304)
                return httpx.Response(200, json=self.signed_policy(), headers={"ETag": f'"rev-{self.revision}"'})
            if path == "/device/event-batches":
                results = []
                for env in body["events"]:
                    ev, eid = env["event"], env["event_id"]
                    if set(ev) != {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}:
                        results.append({"event_id": eid, "outcome": "REJECTED", "reason": "PROHIBITED_FIELD"})
                    elif eid in self.events:
                        results.append({"event_id": eid, "outcome": "DUPLICATE"})
                    else:
                        self.events[eid] = ev
                        results.append({"event_id": eid, "outcome": "ACCEPTED"})
                return httpx.Response(200, json={"batch_id": body["batch_id"], "summary": {}, "results": results})
            if path.endswith("/acknowledgements"):
                self.acks.add(path.split("/")[3])
                return httpx.Response(200, json={})
            if path.endswith("/results"):
                self.results[path.split("/")[3]] = body
                return httpx.Response(200, json={})
            if path.endswith("/confirmations"):
                self.confirmed[path.split("/")[3]] = body["deleted_at"]
                return httpx.Response(200, json={})
            if path == "/device/child-view-tokens":
                t = "cv-" + str(uuid.uuid4())
                self.access[t] = self.now + timedelta(minutes=15)
                return httpx.Response(201, json={"token": t, "expires_at": iso(self.now + timedelta(minutes=15))})
        if path.startswith("/child-view/"):
            tok = req.headers.get("Authorization", "")[7:]
            if not tok.startswith("cv-"):
                return err(401, "UNAUTHENTICATED")
            if path == "/child-view/policy-history":
                return httpx.Response(200, json={"items": self.history, "next_cursor": None})
            if path == "/child-view/me":
                return httpx.Response(200, json={"child_id": self.child_id, "display_name": "Bé An",
                                                 "device_id": self.device_id, "time_zone": "Asia/Ho_Chi_Minh"})
            if path == "/child-view/requests" and req.method == "POST":
                if set(body) - {"type", "domain", "executable"} or (
                        body.get("type") == "BLOCKED_APP" and not self.supports_blocked_app):
                    return err(422, "VALIDATION_FAILED")
                pending = [r for r in self.requests.values() if r["type"] == body["type"] and r["status"] == "PENDING"]
                if len(pending) >= 3:
                    return err(409, "TOO_MANY_PENDING_REQUESTS")
                rid = str(uuid.uuid4())
                self.requests[rid] = {"id": rid, "child_id": self.child_id, "device_id": self.device_id,
                                      "type": body["type"], "domain": body.get("domain"),
                                      "executable": body.get("executable"), "status": "PENDING",
                                      "created_at": iso(self.now), "decision_note": None}
                return httpx.Response(201, json=self.requests[rid])
            if path == "/child-view/requests":
                return httpx.Response(200, json={"items": list(self.requests.values()), "next_cursor": None})
        return err(404, "NOT_FOUND")

    def transport(self):
        return httpx.MockTransport(self.handler)
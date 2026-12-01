import hashlib
import json
import os
import uuid
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def derive_aes_key(secret_source: str | None = None, env_var: str = "OGK_AGENT_SECRET") -> bytes:
    """
    Lấy bí mật từ tham số truyền vào hoặc biến môi trường, suy dẫn thành khóa AES-256 (32 bytes).
    Lưu ý: Khi làm bản chính thức trên Windows, lấy khóa từ DPAPI hoặc biến môi trường (không hardcode).
    """
    raw = secret_source if secret_source is not None else os.environ.get(env_var, "")
    if not raw:
        raise ValueError(f"Thiếu bí mật mã hóa: hãy đặt biến môi trường {env_var} hoặc truyền secret_source.")
    return hashlib.sha256(raw.encode("utf-8")).digest()


class AESGCMCipher:
    def __init__(self, key_32_bytes: bytes):
        if len(key_32_bytes) != 32:
            raise ValueError("Khóa AES-GCM bắt buộc dài đúng 32 bytes (256-bit).")
        self._aesgcm = AESGCM(key_32_bytes)

    def encrypt_text(self, plaintext: str, aad: bytes | None = None) -> str:
        nonce = os.urandom(12)  # 96-bit nonce chuẩn cho AES-GCM
        ct = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
        payload = {
            "nonce_hex": nonce.hex(),
            "ct_hex": ct.hex(),
        }
        return json.dumps(payload, separators=(",", ":"))

    def decrypt_text(self, cipher_json: str, aad: bytes | None = None) -> str:
        obj = json.loads(cipher_json)
        nonce = bytes.fromhex(obj["nonce_hex"])
        ct = bytes.fromhex(obj["ct_hex"])
        pt = self._aesgcm.decrypt(nonce, ct, aad)
        return pt.decode("utf-8")


def build_event_with_key(
    device_id: str,
    child_id: str,
    event_type: str,
    subject: str,
    ts: str,
    duration_sec: int = 0,
    policy_id: str | None = None,
    idempotency_key: str | None = None,
) -> dict:
    """Tạo bản ghi sự kiện đúng các trường cốt lõi của đồ án kèm idempotency_key."""
    key = idempotency_key or str(uuid.uuid4())
    return {
        "idempotency_key": key,
        "ts": ts,
        "device_id": device_id,
        "child_id": child_id,
        "type": event_type,
        "subject": subject,
        "duration_sec": duration_sec,
        "policy_id": policy_id,
    }


def make_batches(events: list[dict], batch_size: int = 20) -> list[list[dict]]:
    """Chia danh sách sự kiện thành các lô nhỏ để gửi lên server khi có mạng lại."""
    if batch_size <= 0:
        raise ValueError("batch_size phải > 0.")
    return [events[i : i + batch_size] for i in range(0, len(events), batch_size)]


def apply_sync_ack(pending_events: list[dict], accepted_keys: set[str]) -> tuple[list[dict], list[dict]]:
    """
    Phân tách sự kiện đã được server ghi nhận (theo idempotency_key) và sự kiện còn chờ gửi lại.
    """
    synced: list[dict] = []
    remaining: list[dict] = []
    for ev in pending_events:
        if ev.get("idempotency_key") in accepted_keys:
            synced.append(ev)
        else:
            remaining.append(ev)
    return synced, remaining


if __name__ == "__main__":
    # 1. Test mã hóa & giải mã AES-GCM với bí mật test tạm thời
    key = derive_aes_key(secret_source="dev-only-test-secret-do-not-hardcode-in-prod")
    cipher = AESGCMCipher(key)

    secret_token_sample = "refresh-token-demo-12345"
    encrypted = cipher.encrypt_text(secret_token_sample)
    decrypted = cipher.decrypt_text(encrypted)
    print("Encrypted:", encrypted)
    print("Decrypted match:", decrypted == secret_token_sample)

    # 2. Test tạo lô sự kiện & chống trùng idempotency_key
    ev1 = build_event_with_key(
        device_id="dev-01",
        child_id="child-01",
        event_type="blocked_domain",
        subject="example.org",
        ts="2026-11-30T14:00:00+07:00",
        duration_sec=0,
        policy_id="pol-v1",
        idempotency_key="idem-evt-001",
    )
    ev2 = build_event_with_key(
        device_id="dev-01",
        child_id="child-01",
        event_type="app_stop",
        subject="sample_app.exe",
        ts="2026-11-30T14:05:00+07:00",
        duration_sec=300,
        policy_id="pol-v1",
        idempotency_key="idem-evt-002",
    )

    batches = make_batches([ev1, ev2], batch_size=1)
    print("Số lô tạo được:", len(batches))

    # Giả lập server xác nhận đã nhận idem-evt-001 nhưng idem-evt-002 chưa xác nhận
    synced, remaining = apply_sync_ack([ev1, ev2], accepted_keys={"idem-evt-001"})
    print("Đã sync:", [e["idempotency_key"] for e in synced])
    print("Còn chờ gửi lại:", [e["idempotency_key"] for e in remaining])
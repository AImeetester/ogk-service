import json
import os
from pathlib import Path
import win32crypt


PROGRAM_DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "OGK" / "Agent"
DEFAULT_DB_PATH = PROGRAM_DATA_DIR / "ogk_agent.db"
DEFAULT_SECRET_FILE = PROGRAM_DATA_DIR / "agent_secret.bin"


def ensure_data_dir(target_dir: Path = PROGRAM_DATA_DIR) -> Path:
    """Tạo thư mục lưu trữ trong ProgramData nếu chưa tồn tại."""
    target_dir.mkdir(parents=True, exist_ok=True)
    return target_dir


def protect_bytes(raw_data: bytes, description: str = "OGKAgentSecret") -> bytes:
    """Mã hóa dữ liệu bằng Windows DPAPI (gắn với máy/tài khoản hiện tại)."""
    return win32crypt.CryptProtectData(raw_data, description, None, None, None, 0)


def unprotect_bytes(cipher_data: bytes) -> bytes:
    """Giải mã dữ liệu đã bảo vệ bằng Windows DPAPI."""
    _, decrypted = win32crypt.CryptUnprotectData(cipher_data, None, None, None, 0)
    return decrypted


def save_protected_config(config_data: dict, file_path: Path = DEFAULT_SECRET_FILE) -> None:
    """Lưu cấu hình nhạy cảm (khóa AES, token, device_id...) đã mã hóa DPAPI xuống đĩa."""
    ensure_data_dir(file_path.parent)
    raw = json.dumps(config_data, ensure_ascii=False).encode("utf-8")
    encrypted = protect_bytes(raw)
    file_path.write_bytes(encrypted)


def load_protected_config(file_path: Path = DEFAULT_SECRET_FILE) -> dict:
    """Đọc và giải mã cấu hình nhạy cảm từ đĩa."""
    if not file_path.exists():
        return {}
    encrypted = file_path.read_bytes()
    raw = unprotect_bytes(encrypted)
    return json.loads(raw.decode("utf-8"))


if __name__ == "__main__":
    # Chạy thử độc lập (lưu ý: khi ghi vào C:\ProgramData cần quyền Administrator)
    test_file = Path("test_dpapi_secret.bin")
    sample = {"device_id": "dev-local-01", "aes_seed": "demo-secret-key-2026"}
    save_protected_config(sample, test_file)
    restored = load_protected_config(test_file)
    print("Dữ liệu giải mã:", restored)
    test_file.unlink(missing_ok=True)
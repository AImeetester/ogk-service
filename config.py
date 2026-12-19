"""Cấu hình của OGK Agent Service.

Đọc từ file JSON trong ProgramData (bộ cài ghi file này), biến môi trường ghi đè từng mục.
Không có bí mật nào trong file cấu hình: token thiết bị nằm trong kho DPAPI (secure_store.py).
"""
from __future__ import annotations

import json
import os
import socket
import sys
from dataclasses import dataclass, field, fields
from pathlib import Path

AGENT_VERSION = "1.0.0"

IS_WINDOWS = sys.platform == "win32"

PROGRAM_DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "OGK" / "Agent"
if not IS_WINDOWS:
    # Chạy thử trên Linux/macOS (unit test): dùng thư mục tạm, không đụng tới ProgramData.
    PROGRAM_DATA_DIR = Path(os.environ.get("OGK_DATA_DIR", "/tmp/ogk-agent"))

DEFAULT_DB_PATH = PROGRAM_DATA_DIR / "ogk_agent.db"
DEFAULT_SECRET_FILE = PROGRAM_DATA_DIR / "agent_secret.bin"
CONFIG_FILE = PROGRAM_DATA_DIR / "agent_config.json"
LOG_DIR = PROGRAM_DATA_DIR.parent / "Logs"


def ensure_data_dir(target_dir: Path = PROGRAM_DATA_DIR) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    return target_dir


@dataclass
class AgentConfig:
    # Địa chỉ API của server (REST). WebSocket suy ra từ địa chỉ này.
    api_base: str = "https://api.openguardkids.com/api/v1"
    # Tên tài khoản Windows của trẻ (bộ cài ghi). Rỗng = áp luật cho mọi tài khoản.
    child_windows_user: str = ""
    # Ghim chứng chỉ (F5): danh sách SHA-256 (hex) của khóa công khai (SPKI) chứng chỉ server.
    # Rỗng = chỉ kiểm tra chứng chỉ theo CA (in cảnh báo vào log).
    pinned_spki_sha256: list[str] = field(default_factory=list)
    # File CA riêng (CA tự ký trong phòng lab). Rỗng = dùng kho CA mặc định.
    ca_bundle: str = ""
    # Lọc web bằng DNS proxy 127.0.0.1:53 và đổi DNS của card mạng.
    dns_enabled: bool = True
    # DNS gốc dùng khi không đọc được DNS cũ của card mạng.
    fallback_upstream_dns: list[str] = field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    # Kết thúc thật tiến trình bị chặn (False = chỉ ghi nhận, dùng khi thử).
    enforce_app_block: bool = True
    # Số giây không có heartbeat của Tray thì tạm dừng thực thi (đặc tả IPC mục 8.1).
    tray_timeout_sec: float = 15.0
    # Tên hiển thị gửi lúc ghép đôi; rỗng = tên máy.
    device_name: str = ""

    @property
    def ws_url(self) -> str:
        base = self.api_base.rstrip("/")
        if base.startswith("https://"):
            base = "wss://" + base[len("https://"):]
        elif base.startswith("http://"):
            base = "ws://" + base[len("http://"):]
        return base + "/device/ws"

    @property
    def api_host(self) -> str:
        rest = self.api_base.split("://", 1)[-1]
        return rest.split("/", 1)[0].split(":", 1)[0].lower()

    def effective_device_name(self) -> str:
        return (self.device_name or socket.gethostname() or "May cua con")[:64]


_ENV_MAP = {
    "api_base": "OGK_API_BASE",
    "child_windows_user": "OGK_CHILD_USER",
    "ca_bundle": "OGK_CA_BUNDLE",
    "dns_enabled": "OGK_DNS_ENABLED",
    "enforce_app_block": "OGK_ENFORCE_APP_BLOCK",
    "device_name": "OGK_DEVICE_NAME",
}


def _coerce(value: str, current):
    if isinstance(current, bool):
        return value.strip().lower() in ("1", "true", "yes", "on")
    if isinstance(current, float):
        return float(value)
    return value


def load_config(path: Path = CONFIG_FILE) -> AgentConfig:
    cfg = AgentConfig()
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))  # utf-8-sig: chấp nhận BOM do PowerShell 5.1 ghi
            known = {f.name for f in fields(AgentConfig)}
            for k, v in data.items():
                if k in known:
                    setattr(cfg, k, v)
        except (OSError, ValueError):
            pass
    for name, env in _ENV_MAP.items():
        if env in os.environ:
            setattr(cfg, name, _coerce(os.environ[env], getattr(cfg, name)))
    return cfg
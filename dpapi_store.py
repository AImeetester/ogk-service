"""Lưu bí mật của agent (token thiết bị, dấu vân máy) bằng Windows DPAPI.

DPAPI phạm vi máy (CRYPTPROTECT_LOCAL_MACHINE) cộng ACL thư mục chỉ SYSTEM/Administrators,
nên tài khoản thường của trẻ không đọc được. Không có khóa nào viết cứng trong mã nguồn (F5).
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from config import DEFAULT_SECRET_FILE, IS_WINDOWS, PROGRAM_DATA_DIR, ensure_data_dir

CRYPTPROTECT_LOCAL_MACHINE = 0x4


def protect_bytes(raw_data: bytes, description: str = "OGKAgentSecret") -> bytes:
    if not IS_WINDOWS:
        # Chỉ dùng cho unit test trên Linux. Bản chạy thật luôn là Windows.
        return b"PLAIN:" + raw_data
    import win32crypt

    return win32crypt.CryptProtectData(raw_data, description, None, None, None, CRYPTPROTECT_LOCAL_MACHINE)


def unprotect_bytes(cipher_data: bytes) -> bytes:
    if not IS_WINDOWS:
        if not cipher_data.startswith(b"PLAIN:"):
            raise ValueError("Dữ liệu không đúng dạng")
        return cipher_data[len(b"PLAIN:"):]
    import win32crypt

    _, decrypted = win32crypt.CryptUnprotectData(cipher_data, None, None, None, 0)
    return decrypted


def save_protected_config(config_data: dict, file_path: Path = DEFAULT_SECRET_FILE) -> None:
    """Ghi nguyên tử: ghi file tạm rồi đổi tên, để mất điện giữa chừng không làm hỏng token."""
    ensure_data_dir(file_path.parent)
    raw = json.dumps(config_data, ensure_ascii=False).encode("utf-8")
    encrypted = protect_bytes(raw)
    fd, tmp = tempfile.mkstemp(dir=str(file_path.parent), prefix=".secret-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(encrypted)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, file_path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_protected_config(file_path: Path = DEFAULT_SECRET_FILE) -> dict:
    if not file_path.exists():
        return {}
    try:
        return json.loads(unprotect_bytes(file_path.read_bytes()).decode("utf-8"))
    except (ValueError, OSError):
        return {}


def lock_down_data_dir(target_dir: Path = PROGRAM_DATA_DIR) -> None:
    """Đặt ACL: chỉ SYSTEM và Administrators được ghi (đề F5, Đặc quyền cục bộ)."""
    if not IS_WINDOWS:
        return
    import subprocess

    ensure_data_dir(target_dir)
    subprocess.run(
        ["icacls", str(target_dir), "/inheritance:r",
         "/grant:r", "*S-1-5-18:(OI)(CI)F",      # SYSTEM
         "/grant:r", "*S-1-5-32-544:(OI)(CI)F"],  # Administrators
        check=False, capture_output=True,
    )
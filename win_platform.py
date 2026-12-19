"""Phần riêng của Windows: phiên người dùng, DNS của card mạng, chính sách DoH của trình duyệt.

Trên hệ điều hành khác các hàm trả giá trị rỗng để unit test chạy được.
"""
from __future__ import annotations

import json
import logging
import subprocess

from config import IS_WINDOWS

log = logging.getLogger("ogk.win")

WTS_SESSION_LOGON = 5
WTS_SESSION_LOGOFF = 6
WTS_SESSION_LOCK = 7
WTS_SESSION_UNLOCK = 8
CREATE_NO_WINDOW = 0x08000000


# ------------------------------------------------------------------ phiên
def active_console_user() -> str | None:
    """Tên tài khoản đang ngồi trước máy (Service tự đọc, không tin tên Tray gửi)."""
    if not IS_WINDOWS:
        return None
    try:
        import win32ts

        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid == 0xFFFFFFFF:
            return None
        name = win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, sid, win32ts.WTSUserName)
        return name or None
    except Exception:
        log.exception("Không đọc được người dùng phiên console")
        return None


def console_session_locked() -> bool | None:
    """Phiên đang ở trước màn hình có đang khóa không, đọc thẳng từ Windows mỗi nhịp.

    Không chỉ dựa vào sự kiện khóa/mở khóa: khi có nhiều tài khoản cùng đăng nhập (chuyển tài khoản),
    phiên của tài khoản khác chạy ngầm cũng gửi sự kiện "khóa", làm Service tưởng máy trẻ đang khóa và
    ngừng đếm giờ. Màn hình khóa của Windows là tiến trình LogonUI.exe chạy trong phiên đang ở trước màn hình.
    Trả None nếu không đọc được (giữ trạng thái cũ)."""
    if not IS_WINDOWS:
        return None
    try:
        import psutil
        import win32ts

        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid == 0xFFFFFFFF:
            return True          # không ai ở trước màn hình
        for p in psutil.process_iter(["name"]):
            if (p.info.get("name") or "").lower() == "logonui.exe":
                try:
                    if win32ts.ProcessIdToSessionId(p.pid) == sid:
                        return True
                except Exception:
                    continue
        return False
    except Exception:
        log.exception("Không đọc được trạng thái khóa của phiên console")
        return None


# ----------------------------------------------------------------- PowerShell
def _ps(script: str, timeout: int = 30) -> str:
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:500])
    return r.stdout


def read_adapter_dns() -> list[dict]:
    """[{index, family: 2|23, servers: [...]}] của các card mạng đang bật."""
    if not IS_WINDOWS:
        return []
    out = _ps(
        "$up = (Get-NetAdapter | Where-Object Status -eq 'Up').ifIndex; "
        "Get-DnsClientServerAddress | Where-Object { $up -contains $_.InterfaceIndex } | "
        "Select-Object InterfaceIndex, AddressFamily, ServerAddresses | ConvertTo-Json -Compress")
    data = json.loads(out or "[]")
    if isinstance(data, dict):
        data = [data]
    return [{"index": int(d["InterfaceIndex"]), "family": int(d["AddressFamily"]),
             "servers": list(d.get("ServerAddresses") or [])} for d in data]


def point_dns_to_proxy(adapters: list[dict]) -> None:
    for idx in sorted({a["index"] for a in adapters}):
        _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ('127.0.0.1','::1')")
    flush_dns_cache()


def restore_dns(original: list[dict]) -> None:
    if not IS_WINDOWS:
        return
    by_idx: dict[int, list[str]] = {}
    for a in original:
        by_idx.setdefault(a["index"], []).extend(a["servers"])
    for idx, servers in by_idx.items():
        real = [s for s in servers if s not in ("127.0.0.1", "::1")]
        try:
            if real:
                lst = ",".join(f"'{s}'" for s in real)
                _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ({lst})")
            else:
                _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses")
        except Exception:
            log.exception("Không khôi phục được DNS cho card %s", idx)
    flush_dns_cache()


def flush_dns_cache() -> None:
    """Chính sách mới có hiệu lực ngay, không chờ TTL trong cache DNS của Windows (F4: 60 giây)."""
    if not IS_WINDOWS:
        return
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=CREATE_NO_WINDOW)


def disable_browser_doh() -> None:
    """Tắt DNS-over-HTTPS của Chrome, Edge, Firefox bằng chính sách máy (HKLM), để trình duyệt đi qua DNS proxy."""
    if not IS_WINDOWS:
        return
    import winreg

    def put(path: str, name: str, value, kind) -> None:
        try:
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                winreg.SetValueEx(k, name, 0, kind, value)
        except OSError:
            log.exception("Không ghi được %s\\%s", path, name)

    put(r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "off", winreg.REG_SZ)
    put(r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "off", winreg.REG_SZ)
    put(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", 0, winreg.REG_DWORD)
    put(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", 1, winreg.REG_DWORD)
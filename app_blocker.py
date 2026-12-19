"""Kiểm soát ứng dụng (F2) và ghi nhận ứng dụng mở/đóng (F3).

Đối chiếu theo tên tệp .exe VÀ mã SHA-256 của tệp thực thi, nên đổi tên notepad.exe thành
game.exe vẫn bị nhận ra nếu phụ huynh chặn theo mã băm. Luật cho phép thắng luật chặn
(precedence ALLOW_RULE > BLOCK_RULE). Mã băm được nhớ theo (đường dẫn, kích thước, thời gian sửa)
để không phải băm lại mọi tiến trình mỗi 2 giây.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

import psutil

from policy import EffectivePolicy

# Không bao giờ chặn chính agent, Tray và các tiến trình hệ thống thiết yếu (NT6: không chặn cuộc gọi khẩn cấp của HĐH).
PROTECTED_EXE = {
    "ogktray.exe", "ogkagentservice.exe", "explorer.exe", "winlogon.exe", "csrss.exe", "lsass.exe",
    "services.exe", "smss.exe", "wininit.exe", "dwm.exe", "logonui.exe", "lockapp.exe", "taskmgr.exe",
    "systemsettings.exe", "searchhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
}
# Tiến trình nền của Windows: không ghi app_start/app_stop cho trẻ (giảm nhiễu, tối thiểu dữ liệu NT2).
BACKGROUND_EXE = PROTECTED_EXE | {
    "svchost.exe", "runtimebroker.exe", "sihost.exe", "ctfmon.exe", "fontdrvhost.exe", "conhost.exe",
    "dllhost.exe", "taskhostw.exe", "backgroundtaskhost.exe", "textinputhost.exe", "smartscreen.exe",
    "securityhealthsystray.exe", "applicationframehost.exe", "widgets.exe", "widgetservice.exe",
    "useroobebroker.exe", "searchprotocolhost.exe", "searchfilterhost.exe", "msedgewebview2.exe",
    "crashpad_handler.exe", "python.exe", "pythonw.exe", "phoneexperiencehost.exe", "gamebar.exe",
    "openconsole.exe", "windowsterminal.exe", "audiodg.exe", "wmiprvse.exe", "onedrive.exe",
}


def compute_sha256(exe_path: str) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(exe_path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


class HashCache:
    def __init__(self):
        self._cache: dict[tuple, str | None] = {}

    def get(self, exe_path: str) -> str | None:
        try:
            st = os.stat(exe_path)
        except OSError:
            return None
        key = (exe_path.lower(), st.st_size, int(st.st_mtime))
        if key not in self._cache:
            if len(self._cache) > 4000:
                self._cache.clear()
            self._cache[key] = compute_sha256(exe_path)
        return self._cache[key]


@dataclass
class AppDecision:
    action: str          # allow | block
    name: str
    reason: str
    set_by: str
    matched_by: str | None = None


class AppBlocker:
    def __init__(self, policy: EffectivePolicy | None = None, dry_run: bool = False):
        self.dry_run = dry_run
        self.hashes = HashCache()
        self.set_policy(policy or EffectivePolicy())

    def set_policy(self, policy: EffectivePolicy) -> None:
        self.allow_names = {r.value for r in policy.app_rules if r.action == "ALLOW" and r.match_type == "EXE_NAME"}
        self.allow_hashes = {r.value for r in policy.app_rules if r.action == "ALLOW" and r.match_type == "SHA256"}
        self.block_names = {r.value: r for r in policy.app_rules if r.action == "BLOCK" and r.match_type == "EXE_NAME"}
        self.block_hashes = {r.value: r for r in policy.app_rules if r.action == "BLOCK" and r.match_type == "SHA256"}

    @property
    def has_rules(self) -> bool:
        return bool(self.block_names or self.block_hashes)

    def evaluate(self, name: str, exe_path: str | None) -> AppDecision:
        n = (name or "").lower()
        if n in PROTECTED_EXE:
            return AppDecision("allow", n, "Tiến trình hệ thống", "system_safety")
        need_hash = bool(self.block_hashes or self.allow_hashes)
        sha = self.hashes.get(exe_path) if (need_hash and exe_path) else None
        # ALLOW_RULE trước BLOCK_RULE
        if n in self.allow_names or (sha and sha in self.allow_hashes):
            return AppDecision("allow", n, "Bố mẹ cho phép", "parent")
        if sha and sha in self.block_hashes:
            r = self.block_hashes[sha]
            return AppDecision("block", n, r.reason or "Ứng dụng bị chặn theo mã tệp", "parent", "sha256")
        if n in self.block_names:
            r = self.block_names[n]
            return AppDecision("block", n, r.reason or "Ứng dụng bị chặn", "parent", "name")
        return AppDecision("allow", n, "Mặc định cho phép", "default")

    def terminate(self, proc: psutil.Process) -> bool:
        if self.dry_run:
            return False
        try:
            proc.kill()
            proc.wait(timeout=3)
            return True
        except (psutil.NoSuchProcess, psutil.TimeoutExpired):
            return True
        except psutil.AccessDenied:
            return False


def _same_user(proc_user: str | None, child_user: str | None) -> bool:
    if not child_user:
        return True
    if not proc_user:
        return False
    return proc_user.split("\\")[-1].lower() == child_user.split("\\")[-1].lower()


class ProcessWatcher:
    """Theo dõi tiến trình của tài khoản trẻ: phát hiện mở/đóng và chặn theo luật."""

    def __init__(self, blocker: AppBlocker):
        self.blocker = blocker
        self._running: dict[int, tuple[str, float]] = {}   # pid -> (tên exe, monotonic lúc thấy)

    def scan(self, mono: float, session_user: str | None, enforce: bool) -> dict:
        started, stopped, blocked = [], [], []
        seen: set[int] = set()
        for proc in psutil.process_iter(["pid", "name", "exe", "username"]):
            info = proc.info
            name = (info.get("name") or "").lower()
            if not name.endswith(".exe") or not _same_user(info.get("username"), session_user):
                continue
            pid = info["pid"]
            seen.add(pid)
            if enforce:
                d = self.blocker.evaluate(name, info.get("exe"))
                if d.action == "block":
                    killed = self.blocker.terminate(proc)
                    blocked.append({"name": name, "reason": d.reason, "set_by": d.set_by,
                                    "matched_by": d.matched_by, "terminated": killed})
                    if killed:
                        seen.discard(pid)
                        continue
            if pid not in self._running and name not in BACKGROUND_EXE:
                self._running[pid] = (name, mono)
                started.append(name)
        for pid in list(self._running):
            if pid not in seen:
                name, t0 = self._running.pop(pid)
                stopped.append({"name": name, "duration_sec": int(max(0, mono - t0))})
        return {"started": started, "stopped": stopped, "blocked": blocked}

    def stop_all(self, mono: float) -> list[dict]:
        """Khi tạm dừng (Tray tắt, đổi ngày): đóng sổ mọi ứng dụng đang mở để thời lượng không cộng dồn sai."""
        out = [{"name": n, "duration_sec": int(max(0, mono - t0))} for n, t0 in self._running.values()]
        self._running.clear()
        return out


def exe_name_from_path(path: str) -> str:
    return Path(path).name.lower()
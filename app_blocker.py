"""Kiểm soát ứng dụng (F2) và ghi nhận ứng dụng mở/đóng (F3).

Đối chiếu theo tên tệp .exe VÀ mã SHA-256 của tệp thực thi, nên đổi tên notepad.exe thành
game.exe vẫn bị nhận ra nếu phụ huynh chặn theo mã băm. Thứ tự quyết định đọc từ `precedence` của chính
sách (miễn chặn > luật cho phép > luật chặn > mặc định cho phép; nhóm nội dung chỉ áp cho website).
Lúc khóa máy (lệnh khóa, ngoài giờ, hết hạn mức) Service KHÔNG tắt hàng loạt ứng dụng: Tray đã khóa màn hình
bằng LockWorkStation, tắt ứng dụng sẽ làm trẻ mất bài đang làm dở.
Mã băm được nhớ theo (đường dẫn, kích thước, thời gian sửa) để không phải băm lại mọi tiến trình mỗi 2 giây.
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
    # Tiến trình nền của Windows và nhà sản xuất máy, chạy suốt phiên dù trẻ không mở (đo trên máy thật 21/12)
    "defendersessionhelper.exe", "shellhost.exe", "ipf_helper.exe", "widgetboard.exe",
    "crossdeviceservice.exe", "crossdeviceresume.exe", "microsoftstartfeedprovider.exe",
    "copilotapphost.exe", "onedrivestandaloneupdater.exe", "windowspackagemanagerserver.exe",
    "softlandingtask.exe", "userinit.exe", "identity_helper.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "searchhost.exe", "lockapp.exe", "searchapp.exe",
    "asusoptimizationstartuptask.exe", "asussoftwaremanageragent.exe", "asusswitch.exe",
    "msedgewebview2.exe", "nissrv.exe", "securityhealthhost.exe", "dataexchangehost.exe",
    "useroobebroker.exe", "ai.exe", "ogktray.exe",
    # Đo thêm trên máy thật chiều 21/12 (chạy suốt phiên dù trẻ không mở; khớp danh sách của Dashboard)
    "copilotapp.exe", "copilotapp_proxy.exe", "filecoauth.exe", "sdxhelper.exe", "esrv.exe",
    "runonce.exe", "rundll32.exe", "pickerhost.exe", "opushutil.exe", "devicecensus.exe",
    "platform_experiences_helper.exe", "systemsettingsbroker.exe", "bdeuisrv.exe",
    "storedesktopextension.exe", "gamebarpresencewriter.exe", "gamebarftserver.exe",
    "microsoftedgeupdate.exe", "onedrive.sync.service.exe", "onedrivelauncher.exe",
    "logi_download_assistant.exe",
    # driver và phần mềm đi kèm máy (Realtek, Brother, Intel, Asus)
    "rtkauduservice64.exe", "rtkuwp.exe", "brctrlcntr.exe", "brlogrx.exe", "brccuxsys.exe",
    "brccboot.exe", "brstmonw.exe", "intelgraphicssoftware.exe", "intelgraphicssoftware.overlay.exe",
    "asussplendid.exe", "asushotkey.exe",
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
        self.policy = policy
        self._need_hash = any(r.match_type == "SHA256" for r in policy.app_rules) or \
            any(e.kind == "SHA256" for e in policy.exemptions)

    @property
    def has_rules(self) -> bool:
        return bool(self.policy.app_rules)

    def evaluate(self, name: str, exe_path: str | None) -> AppDecision:
        n = (name or "").lower()
        if n in PROTECTED_EXE:
            return AppDecision("allow", n, "Tiến trình hệ thống", "system_safety")
        sha = self.hashes.get(exe_path) if (self._need_hash and exe_path) else None

        def names(match_type: str, value: str) -> bool:
            return (match_type == "EXE_NAME" and value == n) or (match_type == "SHA256" and sha is not None and value == sha)

        for kind in self.policy.precedence:
            if kind == "EXEMPTION":
                if any(names(e.kind, e.value) for e in self.policy.exemptions):
                    return AppDecision("allow", n, "Luôn được phép", "system_safety")
            elif kind in ("ALLOW_RULE", "BLOCK_RULE"):
                action = "ALLOW" if kind == "ALLOW_RULE" else "BLOCK"
                for r in self.policy.app_rules:
                    if r.action == action and names(r.match_type, r.value):
                        if action == "ALLOW":
                            return AppDecision("allow", n, r.reason or "Bố mẹ cho phép", "parent")
                        by = "sha256" if r.match_type == "SHA256" else "name"
                        return AppDecision("block", n, r.reason or "Ứng dụng bị chặn", "parent", by)
            elif kind == "DEFAULT_ALLOW":
                break
            # LOCK_COMMAND / SCHEDULE_OR_QUOTA: xử lý bằng khóa màn hình; CATEGORY_BLOCK: chỉ cho website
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
        # Một ứng dụng thường chạy nhiều tiến trình cùng tên (Edge ~10, bản PyInstaller 2).
        # Tính thời lượng theo TÊN: mở khi tiến trình đầu tiên xuất hiện, đóng khi tiến trình cuối cùng biến mất.
        self._running: dict[int, str] = {}       # pid -> tên exe
        self._open: dict[str, float] = {}        # tên exe -> monotonic lúc mở

    def scan(self, mono: float, session_user: str | None, enforce: bool, track: bool = True) -> dict:
        """track=False: vẫn chặn nhưng không tính thời lượng (máy khóa, con không ngồi máy)."""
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
            if track and pid not in self._running and name not in BACKGROUND_EXE:
                self._running[pid] = name
                if name not in self._open:
                    self._open[name] = mono
                    started.append(name)
        for pid in list(self._running):
            if pid not in seen:
                del self._running[pid]
        alive = set(self._running.values())
        for name in list(self._open):
            if name not in alive:
                t0 = self._open.pop(name)
                stopped.append({"name": name, "duration_sec": int(max(0, mono - t0))})
        return {"started": started, "stopped": stopped, "blocked": blocked}

    def stop_all(self, mono: float) -> list[dict]:
        """Khi tạm dừng (Tray tắt, đổi ngày): đóng sổ mọi ứng dụng đang mở để thời lượng không cộng dồn sai."""
        out = [{"name": n, "duration_sec": int(max(0, mono - t0))} for n, t0 in self._open.items()]
        self._running.clear()
        self._open.clear()
        return out


def exe_name_from_path(path: str) -> str:
    return Path(path).name.lower()
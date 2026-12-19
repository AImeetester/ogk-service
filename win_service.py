"""Bọc AgentCore thành Windows Service chạy dưới LocalSystem.

Cài và quản lý (PowerShell quyền Administrator, trong thư mục chứa exe hoặc script):
    OGKAgentService.exe --startup auto install
    sc.exe failure OGKAgentService reset= 86400 actions= restart/5000/restart/5000/restart/30000
    OGKAgentService.exe start | stop | remove
Chạy thử trong cửa sổ console (không cài): python win_service.py debug
"""
from __future__ import annotations

import logging
import sys
import threading

import servicemanager
import win32event
import win32service
import win32serviceutil

from agent_core import AgentCore, setup_logging

log = logging.getLogger("ogk.service")


class OGKAgentWindowsService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKAgentService"
    _svc_display_name_ = "OpenGuard Kids Agent"
    _svc_description_ = ("Hỗ trợ quản lý thời gian dùng máy và lọc ứng dụng/website cho trẻ, minh bạch với trẻ "
                         "(biểu tượng OG luôn hiện ở khay hệ thống).")

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.core: AgentCore | None = None

    def GetAcceptedControls(self):
        # Nhận sự kiện khóa/mở khóa/đăng nhập của Windows để không đếm giờ khi máy khóa (F1).
        return super().GetAcceptedControls() | win32service.SERVICE_ACCEPT_SESSIONCHANGE

    def SvcOtherEx(self, control, event_type, data):
        if control == win32service.SERVICE_CONTROL_SESSIONCHANGE and self.core is not None:
            self.core.on_session_change(event_type)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        if self.core is not None:
            self.core._stop.set()
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        setup_logging()
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE, servicemanager.PYS_SERVICE_STARTED,
                              (self._svc_name_, ""))
        try:
            self.core = AgentCore()
            self.core.start()
            worker = threading.Thread(target=self.core.run_forever, name="ogk-worker", daemon=True)
            worker.start()
            win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)
        except Exception:
            log.exception("Lỗi nghiêm trọng trong SvcDoRun")
            raise
        finally:
            if self.core is not None:
                self.core.stop()


if __name__ == "__main__":
    if len(sys.argv) == 1:
        # Được SCM khởi động (bản đóng gói PyInstaller)
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OGKAgentWindowsService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OGKAgentWindowsService)
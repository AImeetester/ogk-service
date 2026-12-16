import threading
import time
import win32event
import win32service
import win32serviceutil
from config import DEFAULT_DB_PATH, ensure_data_dir

from app_blocker import AppBlocker
from db_cache import LocalCacheDB
from service_runner import AgentRunner
from time_tracker import ScreenTimeTracker
from tray_ipc import TrayIPCBridge, TrayIPCServerThread





class OGKAgentWindowsService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKAgentService"
    _svc_display_name_ = "OGK Child PC Companion Agent Service"
    _svc_description_ = "Dịch vụ chạy nền hỗ trợ quản lý thời gian và kiểm soát ứng dụng/website minh bạch."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self._running = False
        self._worker_thread: threading.Thread | None = None

        ensure_data_dir()
        self.runner = AgentRunner(
            tracker=ScreenTimeTracker(),
            blocker=AppBlocker(dry_run=True),
            cache_db=LocalCacheDB(str(DEFAULT_DB_PATH)),
        )
        self.runner.mark_tray_alive()
        self.ipc_bridge = TrayIPCBridge(
            runner=self.runner,
            api_client=getattr(self.runner, "api_client", None),
        )
        self.ipc_server = TrayIPCServerThread(self.ipc_bridge)
        self.runner.ipc_bridge = self.ipc_bridge
        
    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self._running = False
        win32event.SetEvent(self.stop_event)
        self.ipc_server.stop()

    def SvcDoRun(self):
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        self._running = True
        self._worker_thread = threading.Thread(target=self._run_worker, daemon=True)
        self._worker_thread.start()

        # Khởi động Local IPC (127.0.0.1:47811 + ipc_token.txt) trước khi chờ tín hiệu dừng
        self.ipc_server.start()

        # Chờ tín hiệu dừng từ Windows Service Control Manager (SCM)
        win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)

        

    def _run_worker(self):
        while self._running:
            try:
                res = self.runner.run_once()
                if res.get("should_stop"):
                    self.SvcStop()
                    break
            except Exception:
                # Tránh làm chết thread nền vì một lỗi chu kỳ đơn lẻ
                pass
            time.sleep(2.0)


if __name__ == "__main__":
    # Lệnh quản lý dịch vụ chuẩn của pywin32:
    # python .\win_service.py install
    # python .\win_service.py start
    # python .\win_service.py stop
    # python .\win_service.py remove
    win32serviceutil.HandleCommandLine(OGKAgentWindowsService)



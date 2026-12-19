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
import threading
import traceback
from datetime import datetime
from pathlib import Path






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
        log_path = Path(r"C:\ProgramData\OGK\Logs\agent_service.log")
        log_path.parent.mkdir(parents=True, exist_ok=True)

        def _log(msg: str) -> None:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with log_path.open("a", encoding="utf-8") as f:
                f.write(f"[{ts}] {msg}\n")

        _log("SvcDoRun entered")
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        self._running = True

        try:
            self._worker_thread = threading.Thread(
                target=self._safe_run_worker,
                name="ogk-worker",
                daemon=True,
            )
            self._worker_thread.start()

            ipc_thread = threading.Thread(
                target=self._safe_start_ipc,
                name="ogk-ipc",
                daemon=True,
            )
            ipc_thread.start()

            win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)
        except Exception:
            _log("Fatal in SvcDoRun:\n" + traceback.format_exc())
            raise
        finally:
            self._running = False
            try:
                if getattr(self, "ipc_server", None) is not None and hasattr(self.ipc_server, "stop"):
                    self.ipc_server.stop()
            except Exception:
                _log("Error stopping ipc_server:\n" + traceback.format_exc())
            _log("SvcDoRun exited")
        

    def _run_worker(self):
        log_path = Path(r"C:\ProgramData\OGK\Logs\agent_service.log")
        while self._running:
            try:
                res = self.runner.run_once()
                if isinstance(res, dict) and res.get("should_stop"):
                    self.SvcStop()
                    break
            except Exception:
                with log_path.open("a", encoding="utf-8") as f:
                    f.write(
                        f"[{datetime.now():%Y-%m-%d %H:%M:%S}] Worker cycle error:\n"
                        f"{traceback.format_exc()}\n"
                    )
            time.sleep(2.0)


    def _safe_run_worker(self) -> None:
        log_path = Path(r"C:\ProgramData\OGK\Logs\agent_service.log")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._run_worker()
        except Exception:
            with log_path.open("a", encoding="utf-8") as f:
                f.write(
                    f"[{datetime.now():%Y-%m-%d %H:%M:%S}] Worker crash:\n"
                    f"{traceback.format_exc()}\n"
                )

    def _safe_start_ipc(self) -> None:
        log_path = Path(r"C:\ProgramData\OGK\Logs\agent_service.log")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.ipc_server.start()
        except Exception:
            with log_path.open("a", encoding="utf-8") as f:
                f.write(
                    f"[{datetime.now():%Y-%m-%d %H:%M:%S}] IPC start error:\n"
                    f"{traceback.format_exc()}\n"
                )



if __name__ == "__main__":
    # Lệnh quản lý dịch vụ chuẩn của pywin32:
    # python .\win_service.py install
    # python .\win_service.py start
    # python .\win_service.py stop
    # python .\win_service.py remove
    win32serviceutil.HandleCommandLine(OGKAgentWindowsService)



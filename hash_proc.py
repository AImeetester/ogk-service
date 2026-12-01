import hashlib
from pathlib import Path
import psutil


def get_sha256(file_path: str) -> str | None:
    try:
        path = Path(file_path)
        if not path.is_file():
            return None
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (PermissionError, OSError):
        # Một số tiến trình hệ thống khóa quyền đọc file
        return None


def list_running_apps(limit: int = 10) -> list[dict]:
    results = []
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            exe_path = info.get("exe")
            if exe_path:
                results.append({
                    "pid": info["pid"],
                    "name": info["name"],
                    "exe": exe_path,
                    "sha256": get_sha256(exe_path),
                })
                if len(results) >= limit:
                    break
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return results


if __name__ == "__main__":
    apps = list_running_apps(limit=10)
    for app in apps:
        sha_short = app["sha256"][:16] + "..." if app["sha256"] else "N/A"
        print(f"PID={app['pid']} | {app['name']} | SHA256={sha_short} | {app['exe']}")
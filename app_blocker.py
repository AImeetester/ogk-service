import hashlib
from pathlib import Path
import psutil


def compute_sha256(exe_path: str) -> str | None:
    try:
        path = Path(exe_path)
        if not path.is_file():
            return None
        digest = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest().lower()
    except (PermissionError, OSError):
        return None


class AppBlocker:
    def __init__(
        self,
        blocked_names: set[str] | None = None,
        blocked_hashes: dict[str, dict] | None = None,
        allowed_hashes: set[str] | None = None,
        dry_run: bool = True,
    ):
        # Tên tiến trình chữ thường, ví dụ {"game.exe"}
        self.blocked_names = {n.lower() for n in (blocked_names or set())}
        # Map sha256_hex -> {"reason": "...", "set_by": "parent", "label": "..."}
        self.blocked_hashes = {
            k.lower(): v for k, v in (blocked_hashes or {}).items()
        }
        self.allowed_hashes = {h.lower() for h in (allowed_hashes or set())}
        self.dry_run = dry_run

    def evaluate_process(self, name: str | None, exe_path: str | None) -> dict | None:
        proc_name = (name or "").lower()
        sha256 = compute_sha256(exe_path) if exe_path else None

        # Nếu nằm trong danh sách cho phép theo SHA-256 thì bỏ qua
        if sha256 and sha256 in self.allowed_hashes:
            return None

        # Ưu tiên đối chiếu theo mã SHA-256 (bắt được cả khi đổi tên file .exe)
        if sha256 and sha256 in self.blocked_hashes:
            rule = self.blocked_hashes[sha256]
            return {
                "matched_by": "sha256",
                "sha256": sha256,
                "name": proc_name,
                "exe": exe_path,
                "reason": rule.get("reason", "Ứng dụng nằm trong danh sách chặn theo mã tệp"),
                "set_by": rule.get("set_by", "parent"),
            }

        # Đối chiếu theo tên tiến trình nếu có trong danh sách chặn
        if proc_name and proc_name in self.blocked_names:
            return {
                "matched_by": "name",
                "sha256": sha256,
                "name": proc_name,
                "exe": exe_path,
                "reason": "Ứng dụng nằm trong danh sách chặn theo tên tiến trình",
                "set_by": "parent",
            }

        return None

    def scan_and_enforce(self, skip_pids: set[int] | None = None) -> list[dict]:
        skip_pids = skip_pids or set()
        blocked_events: list[dict] = []

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                pid = proc.info["pid"]
                if pid in skip_pids:
                    continue
                name = proc.info.get("name")
                exe_path = proc.info.get("exe")
                if not exe_path:
                    continue

                decision = self.evaluate_process(name, exe_path)
                if not decision:
                    continue

                terminated = False
                if not self.dry_run:
                    proc.terminate()
                    proc.wait(timeout=3)
                    terminated = True

                blocked_events.append({
                    **decision,
                    "pid": pid,
                    "terminated": terminated,
                    "dry_run": self.dry_run,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
                continue

        return blocked_events


if __name__ == "__main__":
    # Thử nghiệm nhận diện SHA-256 trên chính file notepad.exe của Windows
    sample_exe = r"C:\Windows\System32\notepad.exe"
    sample_hash = compute_sha256(sample_exe)
    print("SHA-256 của notepad.exe:", sample_hash)

    blocker = AppBlocker(
        blocked_names={"fake_game_test.exe"},
        blocked_hashes={
            sample_hash: {
                "reason": "Thử nghiệm chặn theo mã SHA-256 (kể cả khi đổi tên file)",
                "set_by": "parent",
            }
        } if sample_hash else {},
        dry_run=True,  # Đổi thành False nếu muốn terminate thật tiến trình khớp luật
    )

    # Giả lập kiểm tra một file bị đổi tên thành game.exe nhưng giữ nguyên mã SHA-256
    if sample_hash:
        print("Kiểm tra đổi tên thành game.exe:", blocker.evaluate_process("game.exe", sample_exe))

    print("Quét tiến trình hiện tại (dry_run=True):", blocker.scan_and_enforce())
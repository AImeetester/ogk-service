import httpx


class ServerClient:
    def __init__(self, base_url: str, access_token: str | None = None, verify_ssl: bool | str = True):
        self.base_url = base_url.rstrip("/")
        self.access_token = access_token
        self.verify_ssl = verify_ssl

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        return headers

    def ping_docs_or_health(self) -> int:
        with httpx.Client(verify=self.verify_ssl, timeout=10.0) as client:
            resp = client.get(f"{self.base_url}/docs")
            return resp.status_code

    def post_json(self, path: str, payload: dict) -> dict:
        with httpx.Client(verify=self.verify_ssl, timeout=10.0) as client:
            resp = client.post(f"{self.base_url}{path}", json=payload, headers=self._headers())
            resp.raise_for_status()
            return resp.json()

    def enroll_device(self, code: str, windows_user: str | None = None, enroll_path: str = "/api/v1/devices/enroll") -> tuple[int, dict]:
        """Gọi ghép đôi thiết bị lên server và trả về (status_code, json_body)."""
        payload = {"code": code, "windows_user": windows_user}
        try:
            with httpx.Client(verify=self.verify_ssl, timeout=10.0) as client:
                resp = client.post(f"{self.base_url}{enroll_path}", json=payload, headers=self._headers())
            try:
                body = resp.json()
            except ValueError:
                body = {"detail": resp.text}
            if resp.status_code == 200 and isinstance(body, dict):
                token = body.get("access_token") or body.get("device_token")
                if token:
                    self.access_token = token
            return resp.status_code, body if isinstance(body, dict) else {"data": body}
        except httpx.RequestError:
            return 501, {"error": {"code": "SERVER_UNREACHABLE", "message": "Cannot reach server"}}

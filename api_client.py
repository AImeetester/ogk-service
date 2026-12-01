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
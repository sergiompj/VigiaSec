from __future__ import annotations

from urllib.parse import urljoin

import httpx

from app.core.rate_budget import RateBudget
from app.core.ssrf_guard import assert_safe_url


class SafeHttpClient:
    def __init__(self, connect_timeout: int, read_timeout: int, max_redirects: int, budget: RateBudget):
        self.budget = budget
        self.max_redirects = max_redirects
        self.client = httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(read_timeout, connect=connect_timeout),
            verify=True,
            headers={"User-Agent": "SistemaSegurancaScanner/1.0"},
        )

    def get(self, url: str, headers: dict | None = None) -> httpx.Response:
        return self.request("GET", url, headers=headers)

    def request(self, method: str, url: str, headers: dict | None = None) -> httpx.Response:
        assert_safe_url(url)
        current = url
        redirect_count = 0
        while True:
            self.budget.consume()
            response = self.client.request(method, current, headers=headers)
            if response.is_redirect:
                redirect_count += 1
                if redirect_count > self.max_redirects:
                    raise RuntimeError("Numero maximo de redirects excedido")
                location = response.headers.get("location")
                if not location:
                    return response
                current = urljoin(current, location)
                assert_safe_url(current)
                continue
            return response

    def close(self) -> None:
        self.client.close()

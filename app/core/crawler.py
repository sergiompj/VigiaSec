from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from app.core.http_client import SafeHttpClient
from app.core.url_normalizer import normalize_url
from app.core.utils import is_same_host


@dataclass
class PageAsset:
    url: str
    status_code: int
    content_type: str
    title: str
    internal_links: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)


@dataclass
class CrawlResult:
    pages: list[PageAsset]


def crawl(start_url: str, http_client: SafeHttpClient, max_pages: int = 50, max_depth: int = 3) -> CrawlResult:
    queue = deque([(normalize_url(start_url), 0)])
    visited: set[str] = set()
    pages: list[PageAsset] = []

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        if url in visited or depth > max_depth:
            continue
        response = http_client.get(url)
        content_type = response.headers.get("content-type", "")
        if "text/html" not in content_type:
            visited.add(url)
            pages.append(PageAsset(url=url, status_code=response.status_code, content_type=content_type, title=""))
            continue

        soup = BeautifulSoup(response.text, "html.parser")
        title = (soup.title.text.strip() if soup.title and soup.title.text else "")
        links: list[str] = []
        for link in soup.find_all("a", href=True):
            absolute = normalize_url(urljoin(url, link["href"]))
            if is_same_host(start_url, absolute):
                links.append(absolute)
                if absolute not in visited:
                    queue.append((absolute, depth + 1))
        forms = []
        for form in soup.find_all("form"):
            forms.append(
                {
                    "action": form.get("action") or "",
                    "method": (form.get("method") or "GET").upper(),
                    "inputs": [field.get("name") or "" for field in form.find_all(["input", "textarea", "select"])],
                }
            )
        scripts = [urljoin(url, script.get("src")) for script in soup.find_all("script") if script.get("src")]
        comments = [text.strip() for text in soup.find_all(string=lambda value: value and "<!--" not in value and False)]
        pages.append(
            PageAsset(
                url=url,
                status_code=response.status_code,
                content_type=content_type,
                title=title,
                internal_links=sorted(set(links)),
                forms=forms,
                scripts=scripts,
                comments=comments,
            )
        )
        visited.add(url)
    return CrawlResult(pages=pages)

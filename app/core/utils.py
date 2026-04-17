from urllib.parse import urljoin, urlsplit


def is_same_host(base_url: str, candidate: str) -> bool:
    return (urlsplit(base_url).hostname or "").lower() == (urlsplit(candidate).hostname or "").lower()


def safe_join(base_url: str, path: str) -> str:
    return urljoin(base_url.rstrip("/") + "/", path)

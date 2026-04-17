from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.url_normalizer import normalize_url


@dataclass
class ValidatedTarget:
    original_url: str
    normalized_url: str
    scheme: str
    host: str
    port: int | None
    path: str


def validate_target(target_url: str) -> ValidatedTarget:
    parts = urlsplit(target_url.strip())
    if parts.scheme not in {"http", "https"}:
        raise ValueError("Somente URLs http:// ou https:// sao permitidas")
    if not parts.hostname:
        raise ValueError("A URL precisa conter um host valido")
    host = parts.hostname.strip().lower().strip(".")
    if host in {"", ".", ".."}:
        raise ValueError("Host invalido")
    normalized = normalize_url(target_url)
    return ValidatedTarget(
        original_url=target_url,
        normalized_url=normalized,
        scheme=parts.scheme.lower(),
        host=host,
        port=parts.port,
        path=parts.path or "/",
    )

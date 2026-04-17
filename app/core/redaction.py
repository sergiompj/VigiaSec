import re


PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[a-z0-9\-_\.]+"),
    re.compile(r"(?i)(api[_-]?key['\"=: ]+)([a-z0-9\-_]{8,})"),
    re.compile(r"(?i)(secret['\"=: ]+)([a-z0-9\-_]{6,})"),
    re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}\-?\d{2}\b"),
    re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}\-?\d{2}\b"),
]


def redact_text(text: str) -> str:
    redacted = text
    for pattern in PATTERNS:
        redacted = pattern.sub(lambda _: "[REDACTED]", redacted)
    return redacted

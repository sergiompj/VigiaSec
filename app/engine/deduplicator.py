import hashlib

from app.engine.scan_context import FindingRecord


def build_dedupe_key(finding: FindingRecord) -> str:
    raw = "|".join(
        [
            finding.title or "",
            finding.category or "",
            finding.subcategory or "",
            finding.endpoint or "",
            finding.method or "",
            finding.parameter or "",
        ]
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def deduplicate(findings: list[FindingRecord]) -> list[FindingRecord]:
    unique: dict[str, FindingRecord] = {}
    for finding in findings:
        finding.dedupe_key = build_dedupe_key(finding)
        unique.setdefault(finding.dedupe_key, finding)
    return list(unique.values())

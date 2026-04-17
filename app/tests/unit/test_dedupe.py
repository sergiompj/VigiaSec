from app.engine.deduplicator import build_dedupe_key
from app.engine.scan_context import FindingRecord


def test_dedupe_key_is_stable():
    finding = FindingRecord(
        title="A", category="web", subcategory="headers", severity="LOW", confidence="HIGH",
        asset="a", location="a", endpoint="a", method="GET", parameter="", evidence_raw="x",
        evidence_redacted="x", impact="x", recommendation="x"
    )
    assert build_dedupe_key(finding) == build_dedupe_key(finding)

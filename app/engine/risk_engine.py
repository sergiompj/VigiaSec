from app.engine.scan_context import FindingRecord


SEVERITY_WEIGHT = {"INFO": 0.2, "LOW": 1, "MEDIUM": 2, "HIGH": 4, "CRITICAL": 6}
CONFIDENCE_WEIGHT = {"LOW": 0.6, "MEDIUM": 0.85, "HIGH": 1.0}


def score_findings(findings: list[FindingRecord]) -> list[FindingRecord]:
    for finding in findings:
        severity_weight = SEVERITY_WEIGHT.get(finding.severity.upper(), 1)
        confidence_weight = CONFIDENCE_WEIGHT.get(finding.confidence.upper(), 0.85)
        exposure_weight = 1.2 if "privacy" in finding.category.lower() else 1.0
        finding.risk_score = round(severity_weight * confidence_weight * exposure_weight * finding.business_impact, 2)
    return findings

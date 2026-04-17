from app.engine.scan_context import FindingRecord


def map_compliance_labels(findings: list[FindingRecord]) -> list[FindingRecord]:
    for finding in findings:
        labels: set[str] = set(finding.compliance_labels)
        title = finding.title.lower()
        category = finding.category.lower()
        if "cookie" in title:
            labels.update({"ASVS_SESSION", "OWASP_A02"})
        if "graphql" in title or "api" in category:
            labels.add("OWASP_API")
        if "cpf" in title or "cnh" in title or "pii" in category or "lgpd" in category:
            labels.add("LGPD")
        if "auth" in category:
            labels.add("ASVS_ACCESS_CONTROL")
        finding.compliance_labels = sorted(labels)
    return findings

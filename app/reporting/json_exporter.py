import json


def build_json_export(scan, findings, assets):
    payload = {
        "scan": {
            "id": scan.id,
            "target_url": scan.target_url,
            "status": scan.status.value if hasattr(scan.status, "value") else str(scan.status),
            "summary": scan.summary,
        },
        "findings": [
            {
                "title": finding.title,
                "category": finding.category,
                "severity": finding.severity,
                "impact": finding.impact,
                "recommendation": finding.recommendation,
                "evidence_redacted": getattr(finding, "evidence_redacted", getattr(finding, "evidence", "")),
                "risk_score": getattr(finding, "risk_score", 0),
                "compliance_labels": getattr(finding, "compliance_labels", []),
            }
            for finding in findings
        ],
        "assets": [
            {
                "asset_type": asset.asset_type,
                "location": asset.location,
                "parent": asset.parent,
                "metadata": getattr(asset, "metadata", {}),
            }
            for asset in assets
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)

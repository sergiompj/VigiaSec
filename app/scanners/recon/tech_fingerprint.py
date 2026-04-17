from app.core.redaction import redact_text
from app.engine.scan_context import FindingRecord, ScanContext
from app.scanners.base import BaseScanner


class TechFingerprintScanner(BaseScanner):
    name = "tech_fingerprint"
    category = "recon"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        if not context.crawl_result or not context.crawl_result.pages:
            return []
        page = context.crawl_result.pages[0]
        findings: list[FindingRecord] = []
        server_hint = page.metadata.get("server") if hasattr(page, "metadata") else None
        text = page.title.lower()
        techs = []
        if "wordpress" in text:
            techs.append("WordPress")
        if "swagger" in text:
            techs.append("Swagger")
        if server_hint:
            techs.append(server_hint)
        if techs:
            evidence = f"Tecnologias inferidas: {', '.join(sorted(set(techs)))}"
            findings.append(
                FindingRecord(
                    title="Tecnologias detectadas na superficie publica",
                    category="recon",
                    subcategory="fingerprint",
                    severity="INFO",
                    confidence="MEDIUM",
                    asset=context.target.host,
                    location=page.url,
                    endpoint=page.url,
                    method="GET",
                    parameter="",
                    evidence_raw=evidence,
                    evidence_redacted=redact_text(evidence),
                    impact="A tecnologia exposta ajuda a entender a superficie do sistema.",
                    recommendation="Usar essa informacao como contexto para revisao de versoes, hardening e atualizacoes.",
                    scanner_name=self.name,
                )
            )
        return findings

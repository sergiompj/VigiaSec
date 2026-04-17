import socket

from app.core.redaction import redact_text
from app.engine.scan_context import AssetRecord, FindingRecord, ScanContext
from app.scanners.base import BaseScanner


class DNSScanner(BaseScanner):
    name = "dns_scanner"
    category = "recon"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        findings: list[FindingRecord] = []
        try:
            infos = socket.getaddrinfo(context.target.host, None)
            addresses = sorted({item[4][0] for item in infos})
            context.dns_info = {"addresses": addresses}
            for ip in addresses:
                context.discovered_assets.append(AssetRecord(asset_type="host", location=ip, parent=context.target.host))
        except OSError as exc:
            findings.append(
                FindingRecord(
                    title="Falha na resolucao DNS",
                    category="recon",
                    subcategory="dns",
                    severity="MEDIUM",
                    confidence="HIGH",
                    asset=context.target.host,
                    location=context.target.normalized_url,
                    endpoint=context.target.normalized_url,
                    method="GET",
                    parameter="",
                    evidence_raw=str(exc),
                    evidence_redacted=redact_text(str(exc)),
                    impact="Sem resolucao consistente, o alvo pode estar indisponivel ou mal configurado.",
                    recommendation="Revisar DNS do dominio e confirmar a disponibilidade do host.",
                    scanner_name=self.name,
                )
            )
        return findings

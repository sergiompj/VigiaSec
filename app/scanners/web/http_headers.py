from app.core.redaction import redact_text
from app.engine.scan_context import FindingRecord, ScanContext
from app.scanners.base import BaseScanner


SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


class HttpHeadersScanner(BaseScanner):
    name = "http_headers"
    category = "web"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        response = context.http_client.get(context.target.normalized_url)
        findings: list[FindingRecord] = []
        for header in SECURITY_HEADERS:
            if header not in response.headers:
                findings.append(
                    FindingRecord(
                        title=f"Header ausente: {header}",
                        category="web",
                        subcategory="http_headers",
                        severity="MEDIUM",
                        confidence="HIGH",
                        asset=context.target.host,
                        location=context.target.normalized_url,
                        endpoint=context.target.normalized_url,
                        method="GET",
                        parameter="",
                        evidence_raw=f"Header `{header}` nao foi encontrado na resposta principal.",
                        evidence_redacted=f"Header `{header}` nao foi encontrado na resposta principal.",
                        impact="A resposta perde camadas importantes de protecao no navegador.",
                        recommendation=f"Configurar o header `{header}` na aplicacao ou proxy reverso.",
                        scanner_name=self.name,
                    )
                )
        for exposed_header in ("server", "x-powered-by"):
            if response.headers.get(exposed_header):
                evidence = f"O header `{exposed_header}` retornou `{response.headers.get(exposed_header)}`."
                findings.append(
                    FindingRecord(
                        title=f"Header de tecnologia exposto: {exposed_header}",
                        category="web",
                        subcategory="http_headers",
                        severity="LOW",
                        confidence="HIGH",
                        asset=context.target.host,
                        location=context.target.normalized_url,
                        endpoint=context.target.normalized_url,
                        method="GET",
                        parameter="",
                        evidence_raw=evidence,
                        evidence_redacted=redact_text(evidence),
                        impact="A tecnologia exposta facilita enumeracao e inteligencia sobre o ambiente.",
                        recommendation=f"Avaliar mascarar ou remover o header `{exposed_header}`.",
                        scanner_name=self.name,
                    )
                )
        return findings

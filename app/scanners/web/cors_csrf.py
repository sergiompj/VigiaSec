from app.engine.scan_context import FindingRecord, ScanContext
from app.scanners.base import BaseScanner


class CorsCsrfScanner(BaseScanner):
    name = "cors_csrf"
    category = "web"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        response = context.http_client.get(context.target.normalized_url, headers={"Origin": "https://evil.example"})
        findings: list[FindingRecord] = []
        acao = response.headers.get("access-control-allow-origin")
        acac = response.headers.get("access-control-allow-credentials", "")
        if acao in {"*", "https://evil.example"}:
            findings.append(
                FindingRecord(
                    title="CORS excessivamente permissivo",
                    category="web",
                    subcategory="cors_csrf",
                    severity="HIGH" if acac.lower() == "true" else "MEDIUM",
                    confidence="HIGH",
                    asset=context.target.host,
                    location=context.target.normalized_url,
                    endpoint=context.target.normalized_url,
                    method="GET",
                    parameter="Origin",
                    evidence_raw=f"ACAO={acao}; ACAC={acac}",
                    evidence_redacted=f"ACAO={acao}; ACAC={acac}",
                    impact="Outros sites podem conseguir interagir com partes do sistema alem do necessario.",
                    recommendation="Restringir origens confiaveis e revisar o uso de credenciais em CORS.",
                    scanner_name=self.name,
                )
            )
        if context.crawl_result:
            for page in context.crawl_result.pages:
                for form in page.forms:
                    joined = " ".join(form.get("inputs", []))
                    if form.get("method") == "POST" and "csrf" not in joined.lower():
                        findings.append(
                            FindingRecord(
                                title="Formulario POST sem sinal claro de anti-CSRF",
                                category="web",
                                subcategory="cors_csrf",
                                severity="MEDIUM",
                                confidence="MEDIUM",
                                asset=page.url,
                                location=page.url,
                                endpoint=page.url,
                                method="POST",
                                parameter="csrf",
                                evidence_raw=str(form),
                                evidence_redacted=str(form),
                                impact="Formularios sensiveis sem protecao adicional podem aceitar envio indevido.",
                                recommendation="Adicionar token anti-CSRF ou mecanismo equivalente nos formularios POST.",
                                scanner_name=self.name,
                            )
                        )
        return findings

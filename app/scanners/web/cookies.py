from app.core.redaction import redact_text
from app.engine.scan_context import FindingRecord, ScanContext
from app.scanners.base import BaseScanner


class CookiesScanner(BaseScanner):
    name = "cookies"
    category = "web"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        response = context.http_client.get(context.target.normalized_url)
        findings: list[FindingRecord] = []
        for cookie in response.headers.get_list("set-cookie"):
            lowered = cookie.lower()
            checks = [
                ("Secure", "HIGH", "Cookie sem atributo Secure", "Adicionar `Secure` em cookies sensiveis."),
                ("HttpOnly", "HIGH", "Cookie sem atributo HttpOnly", "Adicionar `HttpOnly` para reduzir exposicao a scripts."),
                ("SameSite", "MEDIUM", "Cookie sem atributo SameSite", "Definir `SameSite` de acordo com o fluxo da aplicacao."),
            ]
            for attr, severity, title, recommendation in checks:
                if attr.lower() not in lowered:
                    findings.append(
                        FindingRecord(
                            title=title,
                            category="web",
                            subcategory="cookies",
                            severity=severity,
                            confidence="HIGH",
                            asset=context.target.host,
                            location=context.target.normalized_url,
                            endpoint=context.target.normalized_url,
                            method="GET",
                            parameter="",
                            evidence_raw=cookie,
                            evidence_redacted=redact_text(cookie),
                            impact="Cookies sem atributos de protecao aumentam a superficie para sessao indevida ou abuso do navegador.",
                            recommendation=recommendation,
                            scanner_name=self.name,
                        )
                    )
        return findings

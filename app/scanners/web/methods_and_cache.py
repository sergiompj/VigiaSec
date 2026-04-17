from app.engine.scan_context import FindingRecord, ScanContext
from app.scanners.base import BaseScanner


class MethodsAndCacheScanner(BaseScanner):
    name = "methods_and_cache"
    category = "web"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        response = context.http_client.request("OPTIONS", context.target.normalized_url)
        findings: list[FindingRecord] = []
        allow = response.headers.get("allow", "")
        if any(method in allow.upper() for method in ("TRACE", "TRACK")):
            findings.append(
                FindingRecord(
                    title="Metodo HTTP inseguro potencialmente habilitado",
                    category="web",
                    subcategory="methods_cache",
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    asset=context.target.host,
                    location=context.target.normalized_url,
                    endpoint=context.target.normalized_url,
                    method="OPTIONS",
                    parameter="Allow",
                    evidence_raw=allow,
                    evidence_redacted=allow,
                    impact="Metodos pouco usuais podem ampliar a superficie para testes indevidos ou vazamento.",
                    recommendation="Desabilitar TRACE/TRACK e manter somente metodos estritamente necessarios.",
                    scanner_name=self.name,
                )
            )
        main = context.http_client.get(context.target.normalized_url)
        cache_control = main.headers.get("cache-control", "")
        if "no-store" not in cache_control.lower():
            findings.append(
                FindingRecord(
                    title="Cache-Control sem protecao explicita",
                    category="web",
                    subcategory="methods_cache",
                    severity="LOW",
                    confidence="MEDIUM",
                    asset=context.target.host,
                    location=context.target.normalized_url,
                    endpoint=context.target.normalized_url,
                    method="GET",
                    parameter="Cache-Control",
                    evidence_raw=cache_control or "header ausente",
                    evidence_redacted=cache_control or "header ausente",
                    impact="Conteudo sensivel pode ficar armazenado alem do desejado em navegadores ou proxies.",
                    recommendation="Ajustar Cache-Control, Pragma e Expires conforme a sensibilidade do conteudo.",
                    scanner_name=self.name,
                )
            )
        return findings

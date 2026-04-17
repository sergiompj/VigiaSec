from app.engine.scan_context import FindingRecord, ScanContext
from app.scanners.base import BaseScanner


class SourceMapsScanner(BaseScanner):
    name = "source_maps"
    category = "exposure"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        if not context.crawl_result:
            return []
        findings: list[FindingRecord] = []
        for page in context.crawl_result.pages:
            for script in page.scripts:
                map_url = f"{script}.map"
                try:
                    response = context.http_client.get(map_url)
                except Exception:
                    continue
                if response.status_code == 200:
                    findings.append(
                        FindingRecord(
                            title="Source map publico em producao",
                            category="exposure",
                            subcategory="source_maps",
                            severity="MEDIUM",
                            confidence="HIGH",
                            asset=script,
                            location=map_url,
                            endpoint=map_url,
                            method="GET",
                            parameter="",
                            evidence_raw=f"Source map acessivel em {map_url}",
                            evidence_redacted=f"Source map acessivel em {map_url}",
                            impact="Source maps publicos podem facilitar o entendimento da aplicacao e expor detalhes internos.",
                            recommendation="Despublicar source maps em producao ou restringir o acesso a eles.",
                            scanner_name=self.name,
                        )
                    )
        return findings

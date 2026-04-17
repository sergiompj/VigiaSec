from app.core.redaction import redact_text
from app.core.utils import safe_join
from app.engine.scan_context import AssetRecord, FindingRecord, ScanContext
from app.scanners.base import BaseScanner


COMMON_EXPOSED_PATHS = [
    ".env", ".git/config", ".git/HEAD", "backup.zip", "dump.sql", "swagger",
    "swagger/index.html", "openapi.json", "robots.txt", "sitemap.xml",
    "phpinfo.php", "actuator", "actuator/health", "admin", "debug", "console",
]


class CommonFilesScanner(BaseScanner):
    name = "common_files"
    category = "exposure"

    def run(self, context: ScanContext) -> list[FindingRecord]:
        findings: list[FindingRecord] = []
        for path in COMMON_EXPOSED_PATHS[: context.settings.scan_max_findings_per_category]:
            url = safe_join(context.target.normalized_url, path)
            try:
                response = context.http_client.get(url)
            except Exception:
                continue
            if response.status_code == 200:
                context.discovered_assets.append(AssetRecord(asset_type="file", location=url, parent=context.target.normalized_url))
                severity = "HIGH" if path in {".env", ".git/config", ".git/HEAD", "dump.sql", "openapi.json"} else "MEDIUM"
                evidence = f"O caminho {url} respondeu com status 200."
                findings.append(
                    FindingRecord(
                        title=f"Caminho sensivel acessivel: /{path}",
                        category="exposure",
                        subcategory="common_files",
                        severity=severity,
                        confidence="HIGH",
                        asset=context.target.host,
                        location=url,
                        endpoint=url,
                        method="GET",
                        parameter="",
                        evidence_raw=evidence,
                        evidence_redacted=redact_text(evidence),
                        impact="Arquivos ou paines publicos podem expor configuracao, estrutura ou dados indevidos.",
                        recommendation="Remover, restringir ou proteger esse recurso no ambiente publicado.",
                        scanner_name=self.name,
                    )
                )
        return findings

from __future__ import annotations

from app.core.config import get_settings
from app.core.crawler import crawl
from app.core.http_client import SafeHttpClient
from app.core.rate_budget import RateBudget
from app.core.ssrf_guard import assert_safe_url
from app.core.target_validator import validate_target
from app.engine.compliance_mapper import map_compliance_labels
from app.engine.deduplicator import deduplicate
from app.engine.risk_engine import score_findings
from app.engine.scan_context import AssetRecord, ScanContext
from app.scanners.exposure.common_files import CommonFilesScanner
from app.scanners.exposure.source_maps import SourceMapsScanner
from app.scanners.recon.dns_scanner import DNSScanner
from app.scanners.recon.tech_fingerprint import TechFingerprintScanner
from app.scanners.web.cookies import CookiesScanner
from app.scanners.web.cors_csrf import CorsCsrfScanner
from app.scanners.web.http_headers import HttpHeadersScanner
from app.scanners.web.methods_and_cache import MethodsAndCacheScanner
from app.scanners.web.tls_scanner import TLSScanner


ORDERED_SCANNERS = [
    DNSScanner(),
    TechFingerprintScanner(),
    HttpHeadersScanner(),
    TLSScanner(),
    CookiesScanner(),
    CorsCsrfScanner(),
    MethodsAndCacheScanner(),
    CommonFilesScanner(),
    SourceMapsScanner(),
]


def build_context(scan_id: int, target_url: str, mode: str = "passive") -> ScanContext:
    settings = get_settings()
    target = validate_target(target_url)
    assert_safe_url(target.normalized_url)
    budget = RateBudget(max_requests=settings.scan_max_requests, timeout_seconds=settings.scan_timeout_seconds)
    http_client = SafeHttpClient(
        connect_timeout=settings.scan_connect_timeout,
        read_timeout=settings.scan_read_timeout,
        max_redirects=settings.scan_max_redirects,
        budget=budget,
    )
    return ScanContext(
        scan_id=scan_id,
        target=target,
        settings=settings,
        http_client=http_client,
        budget=budget,
        dns_info={},
        mode=mode,
    )


def run_scan_pipeline(scan_id: int, target_url: str, progress_callback=None) -> dict:
    context = build_context(scan_id=scan_id, target_url=target_url)
    try:
        if progress_callback:
            progress_callback("Validando alvo", 8, "Target validado e protegido por SSRF guard.")
        context.crawl_result = crawl(
            start_url=context.target.normalized_url,
            http_client=context.http_client,
            max_pages=context.settings.scan_max_pages,
            max_depth=context.settings.scan_max_depth,
        )
        for page in context.crawl_result.pages:
            context.discovered_assets.append(
                AssetRecord(asset_type="page", location=page.url, metadata={"title": page.title, "status_code": page.status_code})
            )
            for form in page.forms:
                context.discovered_assets.append(AssetRecord(asset_type="form", location=page.url, parent=page.url, metadata=form))
            for script in page.scripts:
                context.discovered_assets.append(AssetRecord(asset_type="script", location=script, parent=page.url))

        if progress_callback:
            progress_callback("Crawler e discovery", 22, f"{len(context.crawl_result.pages)} pagina(s) processada(s).")

        total = len(ORDERED_SCANNERS)
        for index, scanner in enumerate(ORDERED_SCANNERS, start=1):
            if not scanner.is_applicable(context):
                continue
            findings = scanner.run(context)
            context.findings.extend(findings)
            if progress_callback:
                progress = 22 + int((index / total) * 58)
                progress_callback(f"Scanner: {scanner.name}", progress, f"{scanner.name} executado com {len(findings)} achado(s).")

        context.findings = deduplicate(context.findings)
        context.findings = score_findings(context.findings)
        context.findings = map_compliance_labels(context.findings)
        if progress_callback:
            progress_callback("Risco e correlacao", 90, f"{len(context.findings)} achado(s) apos deduplicacao.")
        return {"context": context, "findings": context.findings, "assets": context.discovered_assets}
    finally:
        context.http_client.close()

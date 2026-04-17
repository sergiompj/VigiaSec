from dataclasses import dataclass, field

from app.core.config import Settings
from app.core.http_client import SafeHttpClient
from app.core.rate_budget import RateBudget
from app.core.target_validator import ValidatedTarget
from app.core.crawler import CrawlResult


@dataclass
class AssetRecord:
    asset_type: str
    location: str
    parent: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass
class FindingRecord:
    title: str
    category: str
    subcategory: str
    severity: str
    confidence: str
    asset: str
    location: str
    endpoint: str
    method: str
    parameter: str
    evidence_raw: str
    evidence_redacted: str
    impact: str
    recommendation: str
    tags: list[str] = field(default_factory=list)
    compliance_labels: list[str] = field(default_factory=list)
    scanner_name: str = ""
    active_test: bool = False
    requires_auth: bool = False
    cvss_score: float = 0.0
    business_impact: float = 1.0
    risk_score: float = 0.0
    dedupe_key: str = ""


@dataclass
class ScanContext:
    scan_id: int
    target: ValidatedTarget
    settings: Settings
    http_client: SafeHttpClient
    budget: RateBudget
    dns_info: dict
    crawl_result: CrawlResult | None = None
    discovered_assets: list[AssetRecord] = field(default_factory=list)
    findings: list[FindingRecord] = field(default_factory=list)
    mode: str = "passive"

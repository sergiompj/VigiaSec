from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class AbuseResilienceScanner(BaseScanner):
    name = "abuse_resilience"
    category = "api"

    def run(self, context: ScanContext):
        return []

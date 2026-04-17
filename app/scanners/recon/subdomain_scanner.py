from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class SubdomainScanner(BaseScanner):
    name = "subdomain_scanner"
    category = "recon"

    def run(self, context: ScanContext):
        return []

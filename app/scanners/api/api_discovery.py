from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class ApiDiscoveryScanner(BaseScanner):
    name = "api_discovery"
    category = "api"

    def run(self, context: ScanContext):
        return []

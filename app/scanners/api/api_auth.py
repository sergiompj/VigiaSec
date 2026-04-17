from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class ApiAuthScanner(BaseScanner):
    name = "api_auth"
    category = "api"

    def run(self, context: ScanContext):
        return []

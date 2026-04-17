from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class ApiAuthorizationScanner(BaseScanner):
    name = "api_authorization"
    category = "api"

    def run(self, context: ScanContext):
        return []

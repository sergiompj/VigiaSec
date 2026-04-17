from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class PIIScanner(BaseScanner):
    name = "pii_scanner"
    category = "privacy"

    def run(self, context: ScanContext):
        return []

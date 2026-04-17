from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class SecretsDetectorScanner(BaseScanner):
    name = "secrets_detector"
    category = "frontend"

    def run(self, context: ScanContext):
        return []

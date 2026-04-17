from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class LGPDAnalyzerScanner(BaseScanner):
    name = "lgpd_analyzer"
    category = "privacy"

    def run(self, context: ScanContext):
        return []

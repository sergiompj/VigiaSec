from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class JsAnalyzerScanner(BaseScanner):
    name = "js_analyzer"
    category = "frontend"

    def run(self, context: ScanContext):
        return []

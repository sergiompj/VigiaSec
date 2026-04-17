from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class DebugPanelsScanner(BaseScanner):
    name = "debug_panels"
    category = "exposure"

    def run(self, context: ScanContext):
        return []

from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class LogicTesterScanner(BaseScanner):
    name = "logic_tester"
    category = "business"

    def run(self, context: ScanContext):
        return []

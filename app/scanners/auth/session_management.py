from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class SessionManagementScanner(BaseScanner):
    name = "session_management"
    category = "auth"

    def run(self, context: ScanContext):
        return []

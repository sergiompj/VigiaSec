from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class LoginDetectionScanner(BaseScanner):
    name = "login_detection"
    category = "auth"

    def run(self, context: ScanContext):
        return []

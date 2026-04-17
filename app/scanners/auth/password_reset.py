from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class PasswordResetScanner(BaseScanner):
    name = "password_reset"
    category = "auth"

    def run(self, context: ScanContext):
        return []

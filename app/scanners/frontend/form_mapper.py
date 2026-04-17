from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class FormMapperScanner(BaseScanner):
    name = "form_mapper"
    category = "frontend"

    def run(self, context: ScanContext):
        return []

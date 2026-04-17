from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class CloudExposureScanner(BaseScanner):
    name = "cloud_exposure"
    category = "exposure"

    def run(self, context: ScanContext):
        return []

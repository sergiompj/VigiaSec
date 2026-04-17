from app.engine.scan_context import FindingRecord, ScanContext


class BaseScanner:
    name = "base"
    category = "base"

    def is_applicable(self, context: ScanContext) -> bool:
        return True

    def run(self, context: ScanContext) -> list[FindingRecord]:
        raise NotImplementedError

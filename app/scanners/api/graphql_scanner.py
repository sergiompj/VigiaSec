from app.engine.scan_context import ScanContext
from app.scanners.base import BaseScanner


class GraphQLScanner(BaseScanner):
    name = "graphql_scanner"
    category = "api"

    def run(self, context: ScanContext):
        return []

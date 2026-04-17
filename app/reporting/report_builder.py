from app.reporting.executive_pdf import build_executive_pdf
from app.reporting.json_exporter import build_json_export
from app.reporting.technical_pdf import build_technical_pdf


def build_reports(scan, findings, assets):
    return {
        "executive_pdf": build_executive_pdf(scan, findings),
        "technical_pdf": build_technical_pdf(scan, findings),
        "json": build_json_export(scan, findings, assets),
    }

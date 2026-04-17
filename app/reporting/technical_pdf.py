from app.reporting.simple_pdf import build_scan_report


def build_technical_pdf(scan, findings):
    return build_scan_report(scan, findings)

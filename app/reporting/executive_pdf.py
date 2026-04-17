from app.reporting.simple_pdf import build_scan_report


def build_executive_pdf(scan, findings):
    return build_scan_report(scan, findings)

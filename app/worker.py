import json
import time

from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import SessionLocal, ensure_schema
from app.models import Asset, Finding, Scan, ScanLog, ScanStatus
from app.workers.tasks import run_scan_task


settings = get_settings()
ensure_schema()


def append_log(db: Session, scan: Scan, message: str, level: str = "info") -> None:
    db.add(ScanLog(scan_id=scan.id, level=level, message=message))
    db.commit()


def update_progress(db: Session, scan: Scan, progress_percent: int, current_step: str, eta_seconds: int | None) -> None:
    scan.progress_percent = progress_percent
    scan.current_step = current_step
    scan.eta_seconds = eta_seconds
    db.commit()


def process_next_scan(db: Session) -> bool:
    scan = db.query(Scan).filter(Scan.status == ScanStatus.pending).order_by(Scan.created_at.asc()).first()
    if not scan:
        return False

    scan.status = ScanStatus.running
    scan.progress_percent = 2
    scan.current_step = "Preparando varredura"
    scan.eta_seconds = 45
    db.commit()
    db.refresh(scan)
    append_log(db, scan, f"Varredura iniciada para {scan.target_url}.")

    try:
        def progress_callback(step_name: str, progress_percent: int, detail: str) -> None:
            eta_seconds = max(3, int((100 - progress_percent) * 0.8))
            update_progress(db, scan, progress_percent, step_name, eta_seconds)
            append_log(db, scan, detail)

        result = run_scan_task(scan_id=scan.id, target_url=scan.target_url, progress_callback=progress_callback)
        context = result["context"]
        findings = result["findings"]
        assets = result["assets"]
        scan.normalized_url = context.target.normalized_url
        scan.target_host = context.target.host
        db.query(Finding).filter(Finding.scan_id == scan.id).delete()
        db.query(Asset).filter(Asset.scan_id == scan.id).delete()
        for finding in findings:
            db.add(
                Finding(
                    scan_id=scan.id,
                    category=finding.category,
                    title=f"{finding.title} | risk={finding.risk_score}",
                    severity=finding.severity.lower(),
                    evidence=finding.evidence_redacted,
                    impact=finding.impact,
                    recommendation=finding.recommendation,
                )
            )
        for asset in assets:
            db.add(
                Asset(
                    scan_id=scan.id,
                    asset_type=asset.asset_type,
                    location=asset.location,
                    parent=asset.parent,
                    metadata_json=json.dumps(asset.metadata, ensure_ascii=False),
                )
            )
        severities = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for finding in findings:
            severities[finding.severity.upper()] += 1
        scan.summary = (
            f"Varredura concluida para {context.target.normalized_url}. "
            f"Achados: {severities['CRITICAL']} criticos, {severities['HIGH']} altos, "
            f"{severities['MEDIUM']} medios, {severities['LOW']} baixos e {severities['INFO']} informativos."
        )
        scan.error_message = None
        scan.status = ScanStatus.completed
        scan.progress_percent = 100
        scan.current_step = "Varredura concluida"
        scan.eta_seconds = 0
        db.commit()
        append_log(db, scan, f"Processamento finalizado com {len(findings)} achado(s) e {len(assets)} asset(s).", level="success")
    except Exception as exc:
        scan.status = ScanStatus.failed
        scan.error_message = str(exc)
        scan.current_step = "Falha na varredura"
        scan.eta_seconds = None
        db.commit()
        append_log(db, scan, f"Falha durante a varredura: {exc}", level="error")
    return True


def main():
    while True:
        db = SessionLocal()
        try:
            found_job = process_next_scan(db)
        finally:
            db.close()
        if not found_job:
            time.sleep(settings.worker_poll_interval)


if __name__ == "__main__":
    main()

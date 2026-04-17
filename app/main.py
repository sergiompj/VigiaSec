from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.db import get_db, ensure_schema
from app.models import Asset, Scan, ScanLog, ScanStatus
from app.reporting import build_scan_report


settings = get_settings()
app = FastAPI(title=settings.app_name)
templates = Jinja2Templates(directory="app/templates")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

ensure_schema()


def format_eta(eta_seconds: int | None) -> str:
    if eta_seconds is None:
        return "Calculando..."
    if eta_seconds <= 0:
        return "Concluindo agora"
    minutes, seconds = divmod(eta_seconds, 60)
    if minutes:
        return f"{minutes}m {seconds:02d}s"
    return f"{seconds}s"


templates.env.filters["eta"] = format_eta


@app.get("/")
def dashboard(request: Request, db: Session = Depends(get_db)):
    active_scan = (
        db.query(Scan)
        .filter(Scan.status.in_([ScanStatus.pending, ScanStatus.running]))
        .order_by(Scan.created_at.desc())
        .first()
    )
    latest_scan = db.query(Scan).order_by(Scan.created_at.desc()).first()
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"app_name": settings.app_name, "active_scan": active_scan, "latest_scan": latest_scan},
    )


@app.post("/scans")
def create_scan(target_url: str = Form(...), db: Session = Depends(get_db)):
    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Informe uma URL valida com http:// ou https://")

    scan = Scan(
        target_url=target_url,
        normalized_url=target_url,
        target_host=parsed.hostname,
        status=ScanStatus.pending,
        progress_percent=0,
        current_step="Na fila para processamento",
        eta_seconds=50,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    db.add(ScanLog(scan_id=scan.id, level="info", message="Varredura criada e adicionada na fila de processamento."))
    db.commit()
    return RedirectResponse(url=f"/scans/{scan.id}", status_code=303)


@app.get("/scans/{scan_id}")
def scan_detail(scan_id: int, request: Request, db: Session = Depends(get_db)):
    scan = (
        db.query(Scan)
        .options(selectinload(Scan.findings), selectinload(Scan.logs))
        .filter(Scan.id == scan_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Varredura nao encontrada")

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(scan.findings, key=lambda item: severity_order[item.severity.value])
    grouped_counts = {level: 0 for level in severity_order}
    for finding in findings:
        grouped_counts[finding.severity.value] += 1

    return templates.TemplateResponse(
        request=request,
        name="scan_detail.html",
        context={
            "app_name": settings.app_name,
            "scan": scan,
            "findings": findings,
            "grouped_counts": grouped_counts,
            "logs": scan.logs,
        },
    )


@app.get("/scans/{scan_id}/report.pdf")
def download_scan_report(scan_id: int, db: Session = Depends(get_db)):
    scan = (
        db.query(Scan)
        .options(selectinload(Scan.findings), selectinload(Scan.logs))
        .filter(Scan.id == scan_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Varredura nao encontrada")
    if scan.status != ScanStatus.completed:
        raise HTTPException(status_code=409, detail="O relatorio em PDF so pode ser baixado quando a varredura terminar")

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(scan.findings, key=lambda item: severity_order[item.severity.value])
    pdf_bytes = build_scan_report(scan, findings)
    filename = f"relatorio-scan-{scan.id}.pdf"
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/scans/{scan_id}/results")
def scan_results(scan_id: int, db: Session = Depends(get_db)):
    scan = (
        db.query(Scan)
        .options(selectinload(Scan.findings), selectinload(Scan.assets))
        .filter(Scan.id == scan_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Varredura nao encontrada")

    severity_order = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in scan.findings:
        severity_order[finding.severity.value] += 1
    return {
        "summary": {
            "risk_score": round(sum(1 for finding in scan.findings if finding.severity.value in {"high", "critical"}) * 1.5, 2),
            "total_findings": len(scan.findings),
            "critical": severity_order["critical"],
            "high": severity_order["high"],
            "medium": severity_order["medium"],
            "low": severity_order["low"],
            "info": severity_order["info"],
        },
        "findings": [
            {
                "title": finding.title,
                "category": finding.category,
                "severity": finding.severity.value,
                "impact": finding.impact,
                "recommendation": finding.recommendation,
                "evidence": finding.evidence,
            }
            for finding in scan.findings
        ],
        "assets": [
            {
                "asset_type": asset.asset_type,
                "location": asset.location,
                "parent": asset.parent,
                "metadata": asset.metadata_json,
            }
            for asset in scan.assets
        ],
        "reports": {
            "executive_pdf": f"/scans/{scan.id}/report.pdf",
            "technical_pdf": f"/scans/{scan.id}/report.pdf",
            "json": f"/scans/{scan.id}/results",
        },
    }


@app.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok"}

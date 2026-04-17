from __future__ import annotations

from io import BytesIO
from urllib.parse import urlparse

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


SEVERITY_LABELS = {
    "critical": "Critico",
    "high": "Alto",
    "medium": "Medio",
    "low": "Baixo",
    "info": "Informativo",
}

RISK_EXPLANATIONS = {
    "critical": "Risco muito alto. Pode permitir danos graves e precisa de correcao imediata.",
    "high": "Risco alto. Merece prioridade porque pode facilitar ataques relevantes.",
    "medium": "Risco moderado. Nao costuma ser o pior problema sozinho, mas aumenta a exposicao do sistema.",
    "low": "Risco baixo. Ainda vale ajustar para reduzir informacoes expostas ou endurecer a seguranca.",
    "info": "Ponto informativo. Serve como observacao para revisao manual e melhoria continua.",
}


def _plain_summary(counters: dict[str, int]) -> str:
    if counters["critical"] > 0 or counters["high"] > 0:
        return "A varredura encontrou pontos que merecem atencao prioritaria e precisam de correcao antes."
    if counters["medium"] > 0:
        return "A varredura encontrou configuracoes que aumentam a exposicao do site e devem entrar no plano de correcao."
    if counters["low"] > 0:
        return "A varredura identificou ajustes de endurecimento e boas praticas para melhorar a postura do ambiente."
    return "A varredura nao encontrou sinais relevantes nesta analise automatica."


def build_scan_report(scan, findings) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("T", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=21, leading=24, textColor=colors.HexColor("#0a2236"), alignment=TA_LEFT, spaceAfter=8)
    subtitle_style = ParagraphStyle("S", parent=styles["BodyText"], fontName="Helvetica", fontSize=10, leading=14, textColor=colors.HexColor("#4d6175"), spaceAfter=14)
    section_style = ParagraphStyle("H", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=13, leading=18, textColor=colors.HexColor("#103b52"), spaceAfter=8)
    body_style = ParagraphStyle("B", parent=styles["BodyText"], fontName="Helvetica", fontSize=10, leading=15, textColor=colors.HexColor("#243746"), spaceAfter=8)
    mono_style = ParagraphStyle("M", parent=body_style, fontName="Courier", fontSize=8.5, leading=12)

    hostname = urlparse(scan.target_url).hostname or scan.target_host
    counters = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        key = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        counters[key] += 1

    elements = [
        Paragraph("Relatorio de Varredura de Seguranca", title_style),
        Paragraph(f"Alvo: <b>{scan.target_url}</b><br/>Host: <b>{hostname}</b><br/>Resumo: {scan.summary or 'Varredura concluida.'}", subtitle_style),
        Paragraph("Resumo Executivo", section_style),
    ]

    summary_table = Table(
        [["Criticos", counters["critical"], "Altos", counters["high"], "Medios", counters["medium"]], ["Baixos", counters["low"], "Informativos", counters["info"], "Progressao", f"{scan.progress_percent}%"]],
        colWidths=[28 * mm, 18 * mm, 24 * mm, 18 * mm, 24 * mm, 18 * mm],
    )
    summary_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#edf5fb")), ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#16364d")), ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 9), ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#c3d4e3")), ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#aac3d8"))]))
    elements.extend([summary_table, Spacer(1, 10), Paragraph(f"<b>Leitura simples:</b> {_plain_summary(counters)}", body_style), Spacer(1, 12)])

    elements.append(Paragraph("Achados Explicados de Forma Simples", section_style))
    for index, finding in enumerate(findings, start=1):
        severity = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        label = SEVERITY_LABELS.get(severity, severity.title())
        evidence = getattr(finding, "evidence", getattr(finding, "evidence_redacted", ""))
        elements.append(Paragraph(f"{index}. <b>{finding.title}</b> | Nivel de atencao: <b>{label}</b>", body_style))
        elements.append(Paragraph(f"<b>O que isso quer dizer:</b> {finding.impact}", body_style))
        elements.append(Paragraph(f"<b>Por que merece atencao:</b> {RISK_EXPLANATIONS.get(severity, '')}", body_style))
        elements.append(Paragraph(f"<b>O que recomendamos fazer:</b> {finding.recommendation}", body_style))
        elements.append(Paragraph(f"<b>Evidencia tecnica:</b> {evidence}", body_style))
        elements.append(Spacer(1, 8))

    if getattr(scan, "logs", None):
        elements.append(Paragraph("Linha do Tempo da Execucao", section_style))
        for log in scan.logs:
            timestamp = log.created_at.strftime("%d/%m/%Y %H:%M:%S") if log.created_at else ""
            elements.append(Paragraph(f"[{timestamp}] {hostname} > {log.message}", mono_style))

    doc.build(elements)
    buffer.seek(0)
    return buffer.getvalue()

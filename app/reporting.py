from __future__ import annotations

from io import BytesIO
from urllib.parse import urlparse

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import Finding, Scan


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


def build_plain_summary(counters: dict[str, int]) -> str:
    if counters["critical"] > 0 or counters["high"] > 0:
        return (
            "A varredura encontrou pontos que merecem atencao prioritaria. "
            "Isso nao significa que o site foi invadido, mas indica caminhos que podem facilitar problemas "
            "se permanecerem sem ajuste."
        )
    if counters["medium"] > 0:
        return (
            "A varredura encontrou configuracoes que nao sao ideais e aumentam a exposicao do site. "
            "O recomendado e corrigir esses pontos antes que sejam combinados com outras falhas."
        )
    if counters["low"] > 0:
        return (
            "A varredura identificou ajustes de endurecimento e boas praticas. "
            "Nao parecem riscos graves neste momento, mas vale corrigir para deixar o ambiente mais seguro."
        )
    return (
        "A varredura nao encontrou sinais relevantes nesta analise automatica. "
        "Mesmo assim, isso nao substitui uma revisao manual mais profunda."
    )


def simplify_finding_title(finding: Finding) -> str:
    translations = {
        "Header ausente": "Configuracao de protecao ausente",
        "Servidor exposto em header HTTP": "Tecnologia do servidor visivel publicamente",
        "Cookie sem atributo Secure": "Cookie sem protecao adequada para conexao segura",
        "Cookie sem atributo HttpOnly": "Cookie mais exposto em caso de script malicioso",
        "Cookie sem atributo SameSite": "Cookie sem protecao extra contra envio indevido",
        "CORS excessivamente permissivo": "Compartilhamento entre sites mais aberto do que o ideal",
        "Caminho sensivel acessivel": "Arquivo ou area sensivel acessivel publicamente",
        "Certificado TLS nao retornado": "Problema na protecao da conexao segura",
        "Falha ao validar servico TLS": "Nao foi possivel confirmar a protecao HTTPS",
        "Porta publica aberta": "Servico de rede exposto para a internet",
        "Referencia potencialmente sensivel em asset frontend": "Referencia publica que pode revelar detalhes internos",
        "Formularios detectados na superficie publica": "Formulario publico encontrado",
    }
    title = finding.title
    for source, target in translations.items():
        if title.startswith(source):
            suffix = title[len(source):]
            return f"{target}{suffix}"
    return title


def build_scan_report(scan: Scan, findings: list[Finding]) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"Relatorio de seguranca - {scan.target_url}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=21,
        leading=24,
        textColor=colors.HexColor("#0a2236"),
        alignment=TA_LEFT,
        spaceAfter=8,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#4d6175"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "ReportSection",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=18,
        textColor=colors.HexColor("#103b52"),
        spaceAfter=8,
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=10,
        leading=15,
        textColor=colors.HexColor("#243746"),
        spaceAfter=8,
    )
    mono_style = ParagraphStyle(
        "ReportMono",
        parent=body_style,
        fontName="Courier",
        fontSize=8.5,
        leading=12,
    )

    hostname = urlparse(scan.target_url).hostname or scan.target_host
    counters = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        counters[finding.severity.value] += 1

    elements = [
        Paragraph("Relatorio de Varredura de Seguranca", title_style),
        Paragraph(
            f"Alvo: <b>{scan.target_url}</b><br/>"
            f"Host: <b>{hostname}</b><br/>"
            f"Status: <b>{scan.status.value}</b><br/>"
            f"Resumo: {scan.summary or 'Varredura concluida sem resumo adicional.'}",
            subtitle_style,
        ),
        Paragraph("Resumo Executivo", section_style),
    ]

    plain_summary = build_plain_summary(counters)

    summary_table = Table(
        [
            ["Criticos", counters["critical"], "Altos", counters["high"], "Medios", counters["medium"]],
            ["Baixos", counters["low"], "Informativos", counters["info"], "Progressao", f"{scan.progress_percent}%"],
        ],
        colWidths=[28 * mm, 18 * mm, 24 * mm, 18 * mm, 24 * mm, 18 * mm],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#edf5fb")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#16364d")),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#c3d4e3")),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#aac3d8")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    elements.extend(
        [
            summary_table,
            Spacer(1, 10),
            Paragraph(f"<b>Leitura simples:</b> {plain_summary}", body_style),
            Paragraph(
                "Este relatorio mostra sinais encontrados por uma verificacao automatica. "
                "Ele ajuda a priorizar correcoes, mas nao substitui um pentest manual completo.",
                body_style,
            ),
            Spacer(1, 12),
        ]
    )

    elements.append(Paragraph("Achados Explicados de Forma Simples", section_style))
    if not findings:
        elements.append(Paragraph("Nenhum achado foi registrado nesta varredura.", body_style))
    else:
        for index, finding in enumerate(findings, start=1):
            severity = SEVERITY_LABELS.get(finding.severity.value, finding.severity.value.title())
            simple_title = simplify_finding_title(finding)
            simple_risk = RISK_EXPLANATIONS.get(finding.severity.value, "")
            elements.append(
                Paragraph(
                    f"{index}. <b>{simple_title}</b>  |  Nivel de atencao: <b>{severity}</b>",
                    body_style,
                )
            )
            elements.append(Paragraph(f"<b>O que isso quer dizer:</b> {finding.impact}", body_style))
            elements.append(Paragraph(f"<b>Por que merece atencao:</b> {simple_risk}", body_style))
            elements.append(Paragraph(f"<b>O que recomendamos fazer:</b> {finding.recommendation}", body_style))
            elements.append(Paragraph(f"<b>Evidencia tecnica:</b> {finding.evidence}", body_style))
            elements.append(Spacer(1, 8))

    elements.append(Paragraph("Linha do Tempo da Execucao", section_style))
    if scan.logs:
        elements.append(
            Paragraph(
                "Abaixo esta um resumo do que o sistema foi fazendo durante a varredura, em ordem cronologica.",
                body_style,
            )
        )
        for log in scan.logs:
            timestamp = log.created_at.strftime("%d/%m/%Y %H:%M:%S") if log.created_at else ""
            elements.append(Paragraph(f"[{timestamp}] {hostname} > {log.message}", mono_style))
    else:
        elements.append(Paragraph("Nenhum evento foi registrado no log desta execucao.", body_style))

    doc.build(elements)
    buffer.seek(0)
    return buffer.getvalue()

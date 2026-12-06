"""Styled PDF report generator for SDLC requirement coverage and code quality audits."""

import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _safe(text: object) -> str:
    """Escape XML entities so arbitrary code/requirement strings render safely in ReportLab."""
    return escape(str(text or ""))


def build_scan_report_pdf(report: dict) -> bytes:
    """Render a scan report dictionary into a formatted PDF document."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title="SDLC Requirement & Code Quality Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#1e3a8a"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#1d4ed8"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyTextCustom",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#0f172a"),
    )
    meta_style = ParagraphStyle(
        "MetaText",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#475569"),
    )

    coverage = report.get("coverage", {})
    quality = report.get("code_quality", {})
    created_raw = report.get("created_at")
    if isinstance(created_raw, datetime):
        created_str = created_raw.strftime("%Y-%m-%d %H:%M UTC")
    else:
        created_str = str(created_raw or "")

    story = [
        Paragraph("SDLC Requirement &amp; Code Quality Report", title_style),
        Paragraph(
            f"<b>Requirement Document:</b> {_safe(report.get('requirement_file'))}<br/>"
            f"<b>Project Files:</b> {_safe(', '.join(report.get('project_files', [])))}<br/>"
            f"<b>Generated:</b> {_safe(created_str)}",
            subtitle_style,
        ),
    ]

    # KPI Summary Table
    kpi_data = [
        ["Requirement Coverage", "Present / Missing", "Code Quality Score", "Project Size"],
        [
            f"{coverage.get('coverage_percent', 0)}%",
            f"{coverage.get('present_count', 0)} Present / {coverage.get('missing_count', 0)} Missing",
            f"{quality.get('score', 0)}/100 (Grade {quality.get('grade', 'N/A')})",
            f"{quality.get('total_lines', 0)} lines / {quality.get('total_files', 0)} files",
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[1.65 * inch, 1.85 * inch, 1.85 * inch, 1.85 * inch])
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1d4ed8")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 9),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#eff6ff")),
                ("TEXTCOLOR", (0, 1), (-1, 1), colors.HexColor("#1e3a8a")),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 10),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#bfdbfe")),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.extend([kpi_table, Spacer(1, 12)])

    # Present in Project
    present_items = coverage.get("present", [])
    story.append(Paragraph(f"Present in Project ({len(present_items)})", heading_style))
    if not present_items:
        story.append(Paragraph("No requirement items matched the uploaded project files.", meta_style))
    else:
        for item in present_items:
            files_text = ", ".join(item.get("matched_files", [])) or "N/A"
            kw_text = ", ".join(item.get("matched_keywords", [])) or "N/A"
            story.append(
                Paragraph(
                    f"<b>[{_safe(item.get('id'))}]</b> ({_safe(item.get('match_percent'))}% match) — "
                    f"{_safe(item.get('text'))}",
                    body_style,
                )
            )
            story.append(
                Paragraph(
                    f"Matched in: {_safe(files_text)} | Keywords: {_safe(kw_text)}",
                    meta_style,
                )
            )
            story.append(Spacer(1, 5))

    # Missing from Project
    missing_items = coverage.get("missing", [])
    story.append(Paragraph(f"Missing from Project ({len(missing_items)})", heading_style))
    if not missing_items:
        story.append(Paragraph("All extracted requirements were found in the project!", body_style))
    else:
        for item in missing_items:
            missing_kw = ", ".join(item.get("missing_keywords", [])) or "none"
            story.append(
                Paragraph(
                    f"<b>[{_safe(item.get('id'))}]</b> ({_safe(item.get('match_percent'))}% match) — "
                    f"{_safe(item.get('text'))}",
                    body_style,
                )
            )
            story.append(Paragraph(f"Missing keywords: {_safe(missing_kw)}", meta_style))
            story.append(Spacer(1, 5))

    # Code Quality & Improvement Suggestions
    suggestions = quality.get("suggestions", [])
    story.append(
        Paragraph(
            f"Code Quality &amp; Improvement Suggestions "
            f"(Comments: {quality.get('comment_ratio_percent', 0)}%)",
            heading_style,
        )
    )
    for sug in suggestions:
        story.append(
            Paragraph(
                f"<b>[{_safe(sug.get('severity'))}] {_safe(sug.get('file'))}</b>: {_safe(sug.get('issue'))}",
                body_style,
            )
        )
        story.append(
            Paragraph(f"Suggestion: {_safe(sug.get('suggestion'))}", meta_style)
        )
        story.append(Spacer(1, 5))

    # File Metrics Table
    file_rows = quality.get("files", [])
    if file_rows:
        story.append(Paragraph("Analyzed File Metrics", heading_style))
        table_rows = [["File", "Lines", "Comment Lines", "Issues Found"]]
        for f in file_rows:
            table_rows.append(
                [
                    Paragraph(_safe(f.get("file")), meta_style),
                    str(f.get("lines", 0)),
                    str(f.get("comments", 0)),
                    str(f.get("issues_found", 0)),
                ]
            )
        metrics_table = Table(table_rows, colWidths=[3.9 * inch, 1.0 * inch, 1.2 * inch, 1.1 * inch])
        metrics_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eff6ff")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(metrics_table)

    doc.build(story)
    return buffer.getvalue()

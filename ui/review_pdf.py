"""Print layout for the structured review report and the final project report."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Table, TableStyle, Spacer, PageBreak

from models.findings import SEVERITY_WEIGHTS, Severity

NAVY = "#12233D"
TEAL = "#046C74"
SLATE = "#405671"
WIDTH = A4[0] - 100


def paragraph(text, size=10, color=NAVY, bold=False, *, keep=False, code=False):
    font = "Courier" if code else "Helvetica-Bold" if bold else "Helvetica"
    style = ParagraphStyle("review", fontName=font, fontSize=size, leading=size*1.37,
                           textColor=colors.HexColor(color), spaceAfter=6, keepWithNext=keep,
                           backColor=colors.HexColor("#EEF4F8") if code else None,
                           borderPadding=5 if code else 0, leftIndent=6 if code else 0,
                           rightIndent=6 if code else 0)
    content = escape(str(text)).replace("\n", "<br/>")
    if code:
        content = content.replace("  ", "&#160;&#160;")
    return Paragraph(content, style)


def heading(text):
    return paragraph(text, 15, NAVY, True, keep=True)


def grid(rows, widths):
    body = [[paragraph(cell, 9, "#FFFFFF" if i == 0 else NAVY, i == 0)
             for cell in row] for i, row in enumerate(rows)]
    table = Table(body, colWidths=[WIDTH*w for w in widths], repeatRows=1, splitInRow=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor(NAVY)),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#EDF4F8"),colors.white]),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 9),
        ("TOPPADDING", (0,0), (-1,-1), 6),
        ("BOTTOMPADDING", (0,0), (-1,-1), 6),
    ]))
    return table


def document(title, story):
    def frame(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor(TEAL))
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(50, A4[1]-40, "CODE REVIEW AGENT     /     " + title.upper())
        canvas.setStrokeColor(colors.HexColor("#C1D2DD"))
        canvas.line(50, A4[1]-50, A4[0]-50, A4[1]-50)
        canvas.line(50, 48, A4[0]-50, 48)
        canvas.setFont("Helvetica", 9)
        canvas.drawString(50, 32, "AI Code Review & Security Analysis Agent")
        canvas.drawRightString(A4[0]-50, 32, f"Page {doc.page}")
        canvas.restoreState()

    data = BytesIO()
    pdf = SimpleDocTemplate(data, pagesize=A4, title=title, leftMargin=44, rightMargin=44,
                            topMargin=62, bottomMargin=58)
    pdf.build(story, onFirstPage=frame, onLaterPages=frame)
    return data.getvalue()


def review_pdf(report):
    counts = report.findings_by_severity
    ordered = sorted(report.findings, key=lambda f: (-SEVERITY_WEIGHTS[f.severity], f.line_number or 0))
    actionable = [f for f in ordered if f.severity != Severity.INFO]
    name = report.metadata.get("filename") or f"{report.language.title()} submission"
    verdict = report.gate_decision
    for symbol in ("❌", "⚠", "️", "✅"):
        verdict = verdict.replace(symbol, "")
    story = [
        paragraph(name, 22, NAVY, True),
        paragraph(f"{report.language.title()}   /   {report.total_lines} lines   /   {report.timestamp:%d %b %Y, %H:%M UTC}   /   Review {report.id[:8]}", 10, SLATE),
        Spacer(1, 9), heading("Overall code quality"),
        paragraph(verdict.strip(), 11, TEAL, True),
        grid([["Code health", "Risk score", "Findings", "Actionable"],
              [f"{report.code_health_score:.1f} / 10", f"{report.overall_risk_score:.1f} / 10",
               len(ordered), len(actionable)]], [.25]*4),
        Spacer(1, 12), heading("Severity breakdown"),
        grid([["Severity", "Count", "Weight", "Points"]] + [
            [level.value.title(), counts[level.value], weight, counts[level.value]*weight]
            for level, weight in SEVERITY_WEIGHTS.items()], [.4,.2,.2,.2]),
        Spacer(1, 6),
        paragraph("Risk is the sum of weighted findings, capped at 10. Code health equals 10 minus risk. Confirm behavior with project tests before merging.", 9, SLATE),
        Spacer(1, 8), heading("Remediation roadmap"),
    ]
    for i, finding in enumerate(actionable, 1):
        location = f"  /  Line {finding.line_number}" if finding.line_number else ""
        story.extend([paragraph(f"{i}.  {finding.severity.value}  /  {finding.title}{location}",10,TEAL,True,keep=True),
                      paragraph(finding.recommendation)])
    if not actionable:
        story.append(paragraph("No scored issues were detected. Review any informational notes and run the application tests."))
    notes = [item for item in ordered if item.severity == Severity.INFO]
    if notes:
        story.append(heading("Informational notes"))
        for item in notes:
            story.append(paragraph(item.description, 9, SLATE))
    if actionable:
        story.extend([PageBreak(), heading("Findings and recommended changes")])
    for finding in actionable:
        labels = [finding.severity.value, f"Line {finding.line_number}" if finding.line_number else "",
                  finding.cwe_id, finding.owasp_category]
        story.extend([Spacer(1, 8), paragraph("   /   ".join(filter(None,labels)), 9, TEAL, True, keep=True),
                      paragraph(finding.title, 12, NAVY, True, keep=True), paragraph(finding.description)])
        if finding.rule_id and finding.evidence:
            story.append(paragraph(f"{finding.rule_id}  /  Evidence at {finding.evidence.location}", 9, TEAL))
            story.append(paragraph(finding.code_snippet, 9, code=True))
        if finding.fix_snippet:
            story.extend([paragraph("Example fix",9,SLATE,True,keep=True),
                          paragraph(finding.fix_snippet,8.5,code=True),Spacer(1,5)])
        if ref := finding.metadata.get("remediation_reference"):
            story.append(paragraph(f"Source   /   {ref}",9,SLATE))
    return document("Static review", story)

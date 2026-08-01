"""PDF report generation for a full password analysis, using reportlab."""

from datetime import datetime

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)

from kpass.utils import human_time

STRENGTH_HEX = {
    "Very Weak": "#cc0000",
    "Weak": "#ff5555",
    "Moderate": "#e6b800",
    "Strong": "#33aa33",
    "Very Strong": "#008000",
}


def generate_pdf_report(password: str, result: dict, stage_info: dict,
                         output_path: str, mask_password: bool = True) -> str:
    """Write a full analysis PDF to output_path and return that path."""
    doc = SimpleDocTemplate(output_path, pagesize=letter,
                             topMargin=2 * cm, bottomMargin=2 * cm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleX", parent=styles["Title"], fontSize=20)
    heading_style = ParagraphStyle("HeadingX", parent=styles["Heading2"], spaceBefore=14)
    normal = styles["Normal"]

    story = []
    story.append(Paragraph("kpass — Password Security Report", title_style))
    story.append(Paragraph(datetime.now().strftime("Generated on %Y-%m-%d at %H:%M:%S"), normal))
    story.append(Spacer(1, 12))
    story.append(HRFlowable(width="100%", color=colors.grey))
    story.append(Spacer(1, 12))

    shown_password = ("*" * result["password_length"]) if mask_password else password
    strength = result["strength"]
    strength_color = STRENGTH_HEX.get(strength, "#000000")

    summary_data = [
        ["Password (masked)" if mask_password else "Password", shown_password],
        ["Length", str(result["password_length"])],
        ["Strength Rating", strength],
        ["Overall Security Score", f"{stage_info['percentage']}%  "
                                    f"({stage_info['cleared_count']}/{stage_info['total_stages']} stages cleared)"],
        ["Raw Entropy", f"{result['base_entropy_bits']} bits"],
        ["Effective Entropy (after penalties)", f"{result['effective_entropy_bits']} bits"],
    ]
    summary_table = Table(summary_data, colWidths=[7 * cm, 9 * cm])
    summary_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f0f0f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TEXTCOLOR", (1, 2), (1, 2), colors.HexColor(strength_color)),
        ("FONTNAME", (1, 2), (1, 2), "Helvetica-Bold"),
        ("FONTNAME", (1, 3), (1, 3), "Helvetica-Bold"),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 18))

    story.append(Paragraph("Character Classes Detected", heading_style))
    classes = result["char_classes"]
    class_text = ", ".join(name for name, present in classes.items() if present) or "none"
    story.append(Paragraph(class_text, normal))

    story.append(Paragraph("Security Stages", heading_style))
    stage_rows = [["Status", "Stage"]]
    for stage in stage_info["stages"]:
        status = "CLEARED" if stage["cleared"] else "FAILED"
        stage_rows.append([status, stage["name"]])

    stage_table = Table(stage_rows, colWidths=[3 * cm, 13 * cm])
    style_cmds = [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e0e0e0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]
    for i, stage in enumerate(stage_info["stages"], start=1):
        color = colors.HexColor("#1a7a1a") if stage["cleared"] else colors.HexColor("#b00000")
        style_cmds.append(("TEXTCOLOR", (0, i), (0, i), color))
        style_cmds.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    stage_table.setStyle(TableStyle(style_cmds))
    story.append(stage_table)
    story.append(Spacer(1, 18))

    story.append(Paragraph("Findings / Weaknesses", heading_style))
    if result["findings"]:
        for f in result["findings"]:
            story.append(Paragraph(f"• {f}", normal))
    else:
        story.append(Paragraph("No weaknesses detected.", normal))
    story.append(Spacer(1, 18))

    story.append(Paragraph("Estimated Crack Time by Attacker Profile", heading_style))
    crack_rows = [["Attack Scenario", "Estimated Average Time"]]
    for profile, seconds in result["crack_times"].items():
        crack_rows.append([profile, human_time(seconds)])
    crack_table = Table(crack_rows, colWidths=[11 * cm, 5 * cm])
    crack_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e0e0e0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(crack_table)
    story.append(Spacer(1, 18))

    if "rockyou_check" in result or "pwned_check" in result:
        story.append(Paragraph("Breach Database Checks", heading_style))
        if "rockyou_check" in result:
            rc = result["rockyou_check"]
            if rc.get("checked"):
                txt = "FOUND in rockyou.txt — leaked password." if rc.get("found") else "Not found in rockyou.txt."
            else:
                txt = f"rockyou.txt check skipped: {rc.get('error')}"
            story.append(Paragraph(f"rockyou.txt: {txt}", normal))
        if "pwned_check" in result:
            pc = result["pwned_check"]
            if pc.get("checked"):
                txt = (f"FOUND in {pc['count']:,} known breaches (HaveIBeenPwned)."
                       if pc.get("pwned") else "Not found in known breaches (HaveIBeenPwned).")
            else:
                txt = f"HaveIBeenPwned check skipped: {pc.get('error')}"
            story.append(Paragraph(f"HaveIBeenPwned: {txt}", normal))
        story.append(Spacer(1, 18))

    story.append(HRFlowable(width="100%", color=colors.grey))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "Generated by kpass — educational password security tool. "
        "This report is for personal password hygiene improvement only.",
        ParagraphStyle("Footer", parent=normal, fontSize=8, textColor=colors.grey)
    ))

    doc.build(story)
    return output_path
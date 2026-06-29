from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    PageBreak
)

from reportlab.lib.styles import (
    getSampleStyleSheet
)


def generate_pdf(
    incident,
    mitre_info,
    llm_report,
    output_file
):

    doc = SimpleDocTemplate(
        output_file
    )

    styles = getSampleStyleSheet()

    content = []

    title = Paragraph(
        "SOC Incident Investigation Report",
        styles["Title"]
    )

    content.append(title)

    content.append(
        Spacer(1, 20)
    )

    content.append(
        Paragraph(
            f"<b>Incident ID:</b> "
            f"{incident['incident_id']}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"<b>Severity:</b> "
            f"{incident['severity']}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"<b>Event Count:</b> "
            f"{incident['event_count']}",
            styles["BodyText"]
        )
    )

    content.append(
        Spacer(1, 15)
    )

    content.append(
        Paragraph(
            "<b>MITRE ATT&CK Techniques</b>",
            styles["Heading2"]
        )
    )

    content.append(
        Paragraph(
            ", ".join(
                mitre_info["techniques"]
            ),
            styles["BodyText"]
        )
    )

    content.append(
        Spacer(1, 15)
    )

    content.append(
        Paragraph(
            "<b>MITRE ATT&CK Tactics</b>",
            styles["Heading2"]
        )
    )

    content.append(
        Paragraph(
            ", ".join(
                mitre_info["tactics"]
            ),
            styles["BodyText"]
        )
    )

    content.append(
        PageBreak()
    )

    content.append(
        Paragraph(
            "AI SOC Analyst Report",
            styles["Heading1"]
        )
    )

    content.append(
        Paragraph(
            llm_report.replace(
                "\n",
                "<br/>"
            ),
            styles["BodyText"]
        )
    )

    doc.build(content)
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
    alert_or_incident,
    mitre_info_or_output_file=None,
    llm_report=None,
    output_file=None
):
    if llm_report is None and output_file is None:
        # New signature: generate_pdf(alert, output_file)
        alert = alert_or_incident
        out_file = mitre_info_or_output_file
        
        incident_id = alert.get("alert_id", "")
        severity = alert.get("severity", "Low")
        
        # Determine event count by querying logs_collection based on hostname and username
        event_count = "Unknown"
        if "_" in incident_id:
            import re
            cleaned_id = re.sub(r'_inc\d+$', '', incident_id)
            parts = cleaned_id.split("_", 1)
            hostname = parts[0]
            username = parts[1] if len(parts) > 1 else "unknown"
            import os
            from dotenv import load_dotenv
            from pymongo import MongoClient
            try:
                # Fast timeout to avoid blocking if MongoDB is offline
                load_dotenv()
                mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
                client = MongoClient(mongo_uri, serverSelectionTimeoutMS=1000)
                db = client["soc_analyst"]
                logs_collection = db["logs"]
                event_count = logs_collection.count_documents({
                    "hostname": hostname,
                    "username": username
                })
            except Exception:
                pass
        
        techniques = alert.get("mitre_techniques", [])
        tactics = alert.get("mitre_tactics", [])
        report_text = alert.get("llm_report", "")
    else:
        # Old signature: generate_pdf(incident, mitre_info, llm_report, output_file)
        incident = alert_or_incident
        mitre_info = mitre_info_or_output_file
        out_file = output_file
        
        incident_id = incident.get("incident_id", "")
        severity = incident.get("severity", "Low")
        event_count = incident.get("event_count", "Unknown")
        techniques = mitre_info.get("techniques", []) if mitre_info else []
        tactics = mitre_info.get("tactics", []) if mitre_info else []
        report_text = llm_report

    if out_file is None:
        out_file = "incident_report.pdf"

    doc = SimpleDocTemplate(
        out_file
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
            f"<b>Incident ID:</b> {incident_id}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"<b>Severity:</b> {severity}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"<b>Event Count:</b> {event_count}",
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
            ", ".join(techniques) if techniques else "None matched",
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
            ", ".join(tactics) if tactics else "None matched",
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

    if report_text:
        content.append(
            Paragraph(
                report_text.replace("\n", "<br/>"),
                styles["BodyText"]
            )
        )
    else:
        content.append(
            Paragraph(
                "No report details available.",
                styles["BodyText"]
            )
        )

    doc.build(content)
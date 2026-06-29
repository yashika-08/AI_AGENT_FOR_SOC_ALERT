from backend.detection.threat_scorer import (
    calculate_severity
)


def build_incident(
    incident_id,
    logs
):

    severities = []

    for log in logs:

        severities.append(
            calculate_severity(log)
        )

    if "Critical" in severities:

        final_severity = "Critical"

    elif "High" in severities:

        final_severity = "High"

    elif "Medium" in severities:

        final_severity = "Medium"

    else:

        final_severity = "Low"

    return {

        "incident_id":
            incident_id,

        "event_count":
            len(logs),

        "severity":
            final_severity,

        "logs":
            logs
    }
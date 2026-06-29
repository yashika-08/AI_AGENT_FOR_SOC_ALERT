from backend.database.mongo import logs_collection

from backend.detection.threat_scorer import (
    calculate_severity
)


def get_high_priority_incident():

    logs = list(
        logs_collection.find(
            {},
            {"_id": 0}
        ).limit(5000)
    )

    for log in logs:

        severity = calculate_severity(log)

        if severity in [
            "High",
            "Critical"
        ]:

            return log

    return None
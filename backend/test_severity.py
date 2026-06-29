from backend.database.mongo import logs_collection

from backend.detection.threat_scorer import (
    calculate_severity
)

logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(20)
)

for log in logs:

    severity = calculate_severity(log)

    print(
        log["event_id"],
        severity
    )
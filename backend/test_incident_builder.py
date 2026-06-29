from backend.database.mongo import (
    logs_collection
)

from backend.correlation.correlator import (
    correlate_events
)

from backend.correlation.incident_builder import (
    build_incident
)

logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(5000)
)

groups = correlate_events(logs)

first_key = list(groups.keys())[0]

incident = build_incident(
    first_key,
    groups[first_key]
)

print(
    incident["incident_id"]
)

print(
    incident["severity"]
)

print(
    incident["event_count"]
)
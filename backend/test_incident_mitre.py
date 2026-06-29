from backend.database.mongo import (
    logs_collection
)

from backend.correlation.correlator import (
    correlate_events
)

from backend.mitre.incident_mitre_mapper import (
    aggregate_mitre
)

logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(5000)
)

groups = correlate_events(logs)

first_key = list(groups.keys())[0]

result = aggregate_mitre(
    groups[first_key]
)

print(result)
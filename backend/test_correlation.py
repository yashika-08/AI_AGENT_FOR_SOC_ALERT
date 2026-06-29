from backend.database.mongo import (
    logs_collection
)

from backend.correlation.correlator import (
    correlate_events
)

logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(5000)
)

incidents = correlate_events(logs)

print(
    f"Total Incident Groups: {len(incidents)}"
)

for key, events in list(
    incidents.items()
)[:5]:

    print("\n")
    print(key)

    print(
        f"Events: {len(events)}"
    )
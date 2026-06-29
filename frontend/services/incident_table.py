from backend.database.mongo import logs_collection

from backend.correlation.correlator import (
    correlate_events
)

from backend.correlation.incident_builder import (
    build_incident
)


def get_incident_table():

    logs = list(
        logs_collection.find(
            {},
            {"_id": 0}
        )
    )

    groups = correlate_events(logs)

    incidents = []

    for key, events in groups.items():

        incident = build_incident(
            key,
            events
        )

        incidents.append(
            {
                "Incident ID":
                    incident["incident_id"],

                "Severity":
                    incident["severity"],

                "Events":
                    incident["event_count"]
            }
        )

    return incidents
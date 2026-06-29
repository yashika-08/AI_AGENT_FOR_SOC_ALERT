from backend.database.mongo import logs_collection

from backend.correlation.correlator import (
    correlate_events
)


def get_incidents():

    logs = list(
        logs_collection.find(
            {},
            {"_id": 0}
        )
    )

    groups = correlate_events(logs)

    return groups
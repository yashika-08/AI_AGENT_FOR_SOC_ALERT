from backend.database.mongo import logs_collection

from backend.correlation.incident_generator import (
    create_incident
)

log = logs_collection.find_one(
    {},
    {"_id": 0}
)

incident = create_incident(log)

print(incident)
from backend.database.mongo import (
    alerts_collection
)

print(
    "Total Alerts:",
    alerts_collection.count_documents({})
)

latest = alerts_collection.find_one(
    sort=[("_id", -1)]
)

print(latest)
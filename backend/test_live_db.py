from backend.database.mongo import logs_collection

print(
    "Total Logs:",
    logs_collection.count_documents({})
)

latest = logs_collection.find_one(
    sort=[("_id", -1)]
)

print("\nLatest Log:\n")
print(latest)
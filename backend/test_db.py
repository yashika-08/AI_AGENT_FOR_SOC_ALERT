from backend.database.mongo import logs_collection

print(
    "Total Logs:",
    logs_collection.count_documents({})
)

first_log = logs_collection.find_one(
    {},
    {"_id": 0}
)

print("\nSample Log:\n")
print(first_log)
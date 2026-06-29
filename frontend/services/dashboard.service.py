from backend.database.mongo import logs_collection


def get_total_logs():
    return logs_collection.count_documents({})
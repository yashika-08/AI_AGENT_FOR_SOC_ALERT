import os
import glob
from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv()

mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
client = MongoClient(mongo_uri, serverSelectionTimeoutMS=1000)

db = client["soc_analyst"]

logs_collection = db["logs"]
alerts_collection = db["alerts"]

def load_logs_with_fallback():
    """
    Loads logs from MongoDB if available, otherwise falls back to loading all offline jsonl logs.
    Returns:
        tuple: (list of logs, bool indicating if MongoDB is available)
    """
    logs = []
    mongodb_available = True
    try:
        # Check connectivity quickly
        client.server_info()
        logs = list(logs_collection.find({}, {"_id": 0}))
    except Exception:
        mongodb_available = False

    if not logs:
        # Get absolute path to the project root relative to this file
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
        pattern = os.path.join(base_dir, "datasets", "sysmon", "**", "*.jsonl")
        jsonl_files = glob.glob(pattern, recursive=True)
        if jsonl_files:
            from backend.parsers.jsonl_parser import load_jsonl
            from backend.parsers.normalizer import normalize_log
            for file_path in jsonl_files:
                category = os.path.basename(os.path.dirname(file_path))
                try:
                    raw_logs = load_jsonl(file_path)
                    if raw_logs:
                        logs.extend([normalize_log(l, category) for l in raw_logs])
                except Exception:
                    pass
    return logs, mongodb_available
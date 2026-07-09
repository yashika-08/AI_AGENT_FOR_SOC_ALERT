# Database connection configuration for MongoDB
import os
from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv()

mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
client = MongoClient(mongo_uri)


db = client["soc_analyst"]

logs_collection = db["logs"]
alerts_collection = db["alerts"]

alert_reports_collection = db[
    "alert_reports"
]
# Database connection configuration for MongoDB
from pymongo import MongoClient


client = MongoClient(
    "mongodb://localhost:27017/"
)

db = client["soc_analyst"]

logs_collection = db["logs"]
alerts_collection = db["alerts"]
from backend.database.mongo import logs_collection

from backend.detection.feature_extractor import (
    extract_features
)

from backend.detection.isolation_forest_detector import (
    train_detector
)


logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(5000)
)

print(
    f"Loaded {len(logs)} logs"
)

df = extract_features(logs)

print(df.head())

predictions = train_detector(df)

anomalies = sum(
    1 for p in predictions
    if p == -1
)

print(
    f"Anomalies Found: {anomalies}"
)
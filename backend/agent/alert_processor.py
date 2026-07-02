from backend.detection.live_detector import detect
from backend.database.mongo import alerts_collection


def process_log(log):

    result = detect(log)

    if result["alert"]:

        alert = {
            **log,
            **result
        }

        alerts_collection.insert_one(
            alert
        )

        return alert

    return None
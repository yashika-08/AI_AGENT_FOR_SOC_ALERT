from backend.detection.live_detector import (
    detect
)

sample = {
    "event_id": 1102
}

print(
    detect(sample)
)
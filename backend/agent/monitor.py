import time

from backend.agent.windows_collector import (
    get_recent_events
)


while True:

    logs = get_recent_events()

    print(
        f"Collected {len(logs)} logs"
    )

    time.sleep(60)
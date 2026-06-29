from backend.agent.windows_collector import (
    get_recent_events
)

logs = get_recent_events()

print(
    f"Collected {len(logs)} events"
)

for log in logs[:10]:

    print(log)
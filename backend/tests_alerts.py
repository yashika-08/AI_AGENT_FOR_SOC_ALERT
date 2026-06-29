from backend.agent.alert_manager import (
    check_alert
)

sample = {

    "event_id": 4625
}

print(
    check_alert(sample)
)
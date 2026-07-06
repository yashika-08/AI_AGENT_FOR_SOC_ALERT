import time

from backend.agent.windows_collector import (
    get_recent_events
)

from backend.agent.alert_manager import (
    check_alert
)

from backend.agent.notifier import (
    send_alert
)


while True:

    logs = get_recent_events(
        limit=20
    )

    for log in logs:

        result = check_alert(
            log
        )

        if result["alert"]:

            send_alert(
                "SOC Alert",
                result["description"]
            )

    time.sleep(60)
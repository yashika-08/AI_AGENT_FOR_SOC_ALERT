from backend.agent.alert_processor import (
    process_log
)

sample = {

    "event_id": 1102,

    "source":
        "Microsoft-Windows-Security-Auditing"
}

alert = process_log(
    sample
)

print(alert)
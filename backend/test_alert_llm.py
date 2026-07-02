from backend.llm.live_alert_explainer import (
    explain_alert
)

sample = {
    "event_id": 1102,
    "description": "Audit Logs Cleared",
    "mitre": "T1070",
    "severity": "Critical"
}

report = explain_alert(
    sample
)

print(report)
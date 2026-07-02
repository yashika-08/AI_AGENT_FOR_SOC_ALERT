HIGH_RISK_EVENTS = {

    4625: {
        "severity": "High",
        "description": "Failed Login Attempt",
        "mitre": "T1110"
    },

    4720: {
        "severity": "High",
        "description": "New User Account Created",
        "mitre": "T1136"
    },

    4728: {
        "severity": "Critical",
        "description": "User Added To Admin Group",
        "mitre": "T1098"
    },

    1102: {
        "severity": "Critical",
        "description": "Audit Logs Cleared",
        "mitre": "T1070"
    }
}


def detect(log):

    event_id = log.get(
        "event_id"
    )

    if event_id in HIGH_RISK_EVENTS:

        result = HIGH_RISK_EVENTS[
            event_id
        ]

        return {
            "alert": True,
            **result
        }

    return {
        "alert": False
    }
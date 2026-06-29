HIGH_RISK_EVENTS = {

    4625: "Failed Login",

    4720: "New User Created",

    4728: "Added To Admin Group",

    1102: "Audit Logs Cleared",

    4688: "Process Creation"
}


def check_alert(log):

    event_id = log.get(
        "event_id"
    )

    if event_id in HIGH_RISK_EVENTS:

        return {

            "alert": True,

            "severity": "High",

            "description":
                HIGH_RISK_EVENTS[event_id]
        }

    return {

        "alert": False
    }
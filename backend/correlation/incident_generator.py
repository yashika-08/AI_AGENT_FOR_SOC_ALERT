from backend.detection.threat_scorer import (
    calculate_severity
)


def create_incident(log):

    return {

        "event_id":
            log.get("event_id"),

        "hostname":
            log.get("hostname"),

        "username":
            log.get("username"),

        "process":
            log.get("process_name"),

        "severity":
            calculate_severity(log),

        "attack_category":
            log.get("attack_category")
    }
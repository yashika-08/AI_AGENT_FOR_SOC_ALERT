from collections import defaultdict


def correlate_events(logs):

    incidents = defaultdict(list)

    for log in logs:

        hostname = (
            log.get("hostname")
            or "unknown_host"
        )

        username = (
            log.get("username")
            or "unknown_user"
        )

        key = f"{hostname}_{username}"

        incidents[key].append(log)

    return incidents
import win32evtlog


def get_recent_events(limit=50):

    server = "localhost"
    log_type = "Security"

    hand = win32evtlog.OpenEventLog(
        server,
        log_type
    )

    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ
        |
        win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    events = win32evtlog.ReadEventLog(
        hand,
        flags,
        0
    )

    logs = []

    for event in events[:limit]:

        logs.append(
    {
        "event_id":
            event.EventID & 0xFFFF,

        "source":
            event.SourceName,

        "record":
            event.RecordNumber,

        "computer":
            event.ComputerName,

        "timestamp":
            str(event.TimeGenerated)
    }
)

    return logs
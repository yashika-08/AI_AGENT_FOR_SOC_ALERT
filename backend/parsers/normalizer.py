def normalize_log(log, attack_category):

    return {
        "timestamp": log.get("@timestamp"),
        "event_id": log.get("EventID"),
        "hostname": log.get("Hostname"),
        "username": log.get("SubjectUserName"),
        "process_name":
            log.get("NewProcessName")
            or log.get("ProcessName"),

        "command_line":
            log.get("CommandLine"),

        "source":
            log.get("SourceName"),

        "attack_category":
            attack_category
    }
def calculate_severity(log):

    event_id = log.get("event_id")

    process = str(
        log.get("process_name")
    ).lower()

    command = str(
        log.get("command_line")
    ).lower()

    score = 0

    # Suspicious Event IDs

    if event_id == 4688:
        score += 30

    if event_id == 1102:
        score += 40

    # Suspicious Tools

    if "mimikatz" in process:
        score += 50

    if "sharpview" in process:
        score += 40

    # Suspicious Commands

    if "powershell" in command:
        score += 20

    if "encodedcommand" in command:
        score += 40

    # Severity Mapping

    if score >= 80:
        return "Critical"

    elif score >= 50:
        return "High"

    elif score >= 20:
        return "Medium"

    return "Low"
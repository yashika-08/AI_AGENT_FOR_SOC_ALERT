MITRE_RULES = {

    # Command & Scripting Interpreter
    "powershell": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution"
    },

    # Credential Dumping
    "mimikatz": {
        "technique_id": "T1003",
        "technique_name": "Credential Dumping",
        "tactic": "Credential Access"
    },

    # SharpView
    "sharpview": {
        "technique_id": "T1087",
        "technique_name": "Account Discovery",
        "tactic": "Discovery"
    }
}


def map_to_mitre(log):

    process = str(
        log.get("process_name")
    ).lower()

    command = str(
        log.get("command_line")
    ).lower()

    for keyword, mapping in MITRE_RULES.items():

        if keyword in process:
            return mapping

        if keyword in command:
            return mapping

    return {
        "technique_id": "Unknown",
        "technique_name": "Unknown",
        "tactic": "Unknown"
    }
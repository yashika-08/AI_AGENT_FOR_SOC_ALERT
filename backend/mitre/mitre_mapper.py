MITRE_RULES = {

    # Command & Scripting Interpreter
    "powershell": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution"
    },
    "cmd.exe": {
        "technique_id": "T1059.003",
        "technique_name": "Windows Command Shell",
        "tactic": "Execution"
    },
    
    # Credential Dumping
    "mimikatz": {
        "technique_id": "T1003",
        "technique_name": "Credential Dumping",
        "tactic": "Credential Access"
    },
    "procdump": {
        "technique_id": "T1003.001",
        "technique_name": "LSASS Memory",
        "tactic": "Credential Access"
    },

    # Discovery
    "sharpview": {
        "technique_id": "T1087",
        "technique_name": "Account Discovery",
        "tactic": "Discovery"
    },
    "whoami": {
        "technique_id": "T1033",
        "technique_name": "System Owner/User Discovery",
        "tactic": "Discovery"
    },
    "ipconfig": {
        "technique_id": "T1016",
        "technique_name": "System Network Configuration Discovery",
        "tactic": "Discovery"
    },
    "net.exe": {
        "technique_id": "T1087",
        "technique_name": "Account Discovery",
        "tactic": "Discovery"
    },

    # Persistence
    "schtasks": {
        "technique_id": "T1053.005",
        "technique_name": "Scheduled Task",
        "tactic": "Persistence"
    },
    "reg.exe": {
        "technique_id": "T1547.001",
        "technique_name": "Registry Run Keys / Startup Folder",
        "tactic": "Persistence"
    },

    # Lateral Movement
    "psexec": {
        "technique_id": "T1569.002",
        "technique_name": "Service Execution",
        "tactic": "Lateral Movement"
    },
    "wmic": {
        "technique_id": "T1047",
        "technique_name": "Windows Management Instrumentation",
        "tactic": "Execution"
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
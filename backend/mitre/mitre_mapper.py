def map_to_mitre(log):
    """
    Maps a log to MITRE ATT&CK techniques based on event ID, process name, and command line.
    Returns a list of dicts, where each dict represents a matched technique:
    {
        "technique_id": "...",
        "technique_name": "...",
        "tactic": "..."
    }
    """
    matches = []

    # Get event ID
    event_id = log.get("event_id")
    if event_id is not None:
        try:
            event_id = int(event_id)
        except (ValueError, TypeError):
            pass

    # Extract processes, commands, and target properties
    process = str(log.get("process_name") or "").lower()
    command = str(log.get("command_line") or "").lower()
    target_image = str(log.get("TargetImage") or log.get("target_image") or "").lower()
    target_filename = str(log.get("TargetFilename") or log.get("target_filename") or "").lower()

    # 1. Event-ID-based rules (Sysmon IDs checked first)
    if event_id == 3:
        matches.append({
            "technique_id": "T1071",
            "technique_name": "Application Layer Protocol",
            "tactic": "Command and Control"
        })
    elif event_id == 8:
        matches.append({
            "technique_id": "T1055",
            "technique_name": "Process Injection",
            "tactic": "Defense Evasion"
        })
    elif event_id == 10:
        if "lsass.exe" in target_image or "lsass.exe" in process or "lsass.exe" in command:
            matches.append({
                "technique_id": "T1003.001",
                "technique_name": "LSASS Memory",
                "tactic": "Credential Access"
            })
    elif event_id == 11:
        if "temp" in target_filename or "downloads" in target_filename:
            matches.append({
                "technique_id": "T1105",
                "technique_name": "Ingress Tool Transfer",
                "tactic": "Command and Control"
            })
    elif event_id in [12, 13, 14]:
        matches.append({
            "technique_id": "T1547.001",
            "technique_name": "Registry Run Keys / Startup Folder",
            "tactic": "Persistence"
        })
    elif event_id == 22:
        matches.append({
            "technique_id": "T1071.004",
            "technique_name": "DNS",
            "tactic": "Command and Control"
        })

    # 2. Keyword-based rules for process_name/command_line
    
    # --- Execution ---
    # cmd.exe
    if "cmd.exe" in process or "cmd.exe" in command:
        matches.append({
            "technique_id": "T1059.003",
            "technique_name": "Windows Command Shell",
            "tactic": "Execution"
        })
    # wscript/cscript
    if any(k in process or k in command for k in ["wscript", "cscript"]):
        matches.append({
            "technique_id": "T1059.005",
            "technique_name": "Visual Basic",
            "tactic": "Execution"
        })
    # regsvr32
    if "regsvr32" in process or "regsvr32" in command:
        matches.append({
            "technique_id": "T1218.010",
            "technique_name": "Regsvr32",
            "tactic": "Execution"
        })
    # rundll32
    if "rundll32" in process or "rundll32" in command:
        matches.append({
            "technique_id": "T1218.011",
            "technique_name": "Rundll32",
            "tactic": "Execution"
        })
    # mshta
    if "mshta" in process or "mshta" in command:
        matches.append({
            "technique_id": "T1218.005",
            "technique_name": "Mshta",
            "tactic": "Execution"
        })
    # powershell (existing keyword rule, execution)
    if "powershell" in process or "powershell" in command:
        matches.append({
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "tactic": "Execution"
        })

    # --- Persistence ---
    # schtasks
    if "schtasks" in process or "schtasks" in command:
        matches.append({
            "technique_id": "T1053.005",
            "technique_name": "Scheduled Task",
            "tactic": "Persistence"
        })
    # reg add ... run
    if "reg add" in command and "run" in command:
        matches.append({
            "technique_id": "T1547.001",
            "technique_name": "Registry Run Keys / Startup Folder",
            "tactic": "Persistence"
        })
    # sc create
    if "sc create" in command or "sc create" in process or "sc.exe create" in command:
        matches.append({
            "technique_id": "T1543.003",
            "technique_name": "Windows Service",
            "tactic": "Persistence"
        })

    # --- Credential Access ---
    # mimikatz (existing keyword rule)
    if "mimikatz" in process or "mimikatz" in command:
        matches.append({
            "technique_id": "T1003",
            "technique_name": "Credential Dumping",
            "tactic": "Credential Access"
        })
    # procdump+lsass
    if ("procdump" in process or "procdump" in command) and ("lsass" in process or "lsass" in command or "lsass" in target_image):
        matches.append({
            "technique_id": "T1003.001",
            "technique_name": "LSASS Memory",
            "tactic": "Credential Access"
        })
    # secretsdump
    if "secretsdump" in process or "secretsdump" in command:
        matches.append({
            "technique_id": "T1003",
            "technique_name": "Credential Dumping",
            "tactic": "Credential Access"
        })
    # vaultcmd
    if "vaultcmd" in process or "vaultcmd" in command:
        matches.append({
            "technique_id": "T1555.004",
            "technique_name": "Windows Credential Manager",
            "tactic": "Credential Access"
        })

    # --- Discovery ---
    # sharpview (existing keyword rule)
    if "sharpview" in process or "sharpview" in command:
        matches.append({
            "technique_id": "T1087",
            "technique_name": "Account Discovery",
            "tactic": "Discovery"
        })
    # whoami
    if "whoami" in process or "whoami" in command:
        matches.append({
            "technique_id": "T1033",
            "technique_name": "System Owner/User Discovery",
            "tactic": "Discovery"
        })
    # net user/net group
    if any(k in command or k in process for k in ["net user", "net group"]):
        matches.append({
            "technique_id": "T1087",
            "technique_name": "Account Discovery",
            "tactic": "Discovery"
        })
    # nltest
    if "nltest" in process or "nltest" in command:
        matches.append({
            "technique_id": "T1482",
            "technique_name": "Domain Trust Discovery",
            "tactic": "Discovery"
        })
    # tasklist
    if "tasklist" in process or "tasklist" in command:
        matches.append({
            "technique_id": "T1057",
            "technique_name": "Process Discovery",
            "tactic": "Discovery"
        })

    # --- Lateral Movement ---
    # psexec
    if "psexec" in process or "psexec" in command:
        matches.append({
            "technique_id": "T1569.002",
            "technique_name": "Service Execution",
            "tactic": "Lateral Movement"
        })
    # wmic /node:
    if ("wmic" in process or "wmic" in command) and "/node:" in command:
        matches.append({
            "technique_id": "T1047",
            "technique_name": "Windows Management Instrumentation",
            "tactic": "Lateral Movement"
        })
    # Invoke-Command
    if "invoke-command" in process or "invoke-command" in command:
        matches.append({
            "technique_id": "T1021.006",
            "technique_name": "Windows Remote Management",
            "tactic": "Lateral Movement"
        })

    # --- Defense Evasion ---
    # -enc/-encodedcommand
    if any(k in command for k in ["-enc", "-encodedcommand"]):
        matches.append({
            "technique_id": "T1027",
            "technique_name": "Obfuscated Files or Information",
            "tactic": "Defense Evasion"
        })
    # executionpolicy bypass
    if "executionpolicy" in command and "bypass" in command:
        matches.append({
            "technique_id": "T1562.001",
            "technique_name": "Impair Defenses: Disable or Modify Tools",
            "tactic": "Defense Evasion"
        })
    # vssadmin delete shadows
    if "vssadmin" in command and "delete" in command and "shadows" in command:
        matches.append({
            "technique_id": "T1490",
            "technique_name": "Inhibit System Recovery",
            "tactic": "Defense Evasion"
        })

    # Deduplicate matches by technique_id while preserving order
    unique_matches = []
    seen = set()
    for m in matches:
        if m["technique_id"] not in seen:
            seen.add(m["technique_id"])
            unique_matches.append(m)

    if not unique_matches:
        return [{
            "technique_id": "Unknown",
            "technique_name": "Unknown",
            "tactic": "Unknown"
        }]

    return unique_matches
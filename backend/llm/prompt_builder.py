def build_prompt(
    incident,
    mitre_info
):

    return f"""
You are a senior SOC analyst.

Analyze this security incident.

Incident Details:

Event ID:
{incident.get('event_id')}

Host:
{incident.get('hostname')}

User:
{incident.get('username')}

Process:
{incident.get('process')}

Severity:
{incident.get('severity')}

Attack Category:
{incident.get('attack_category')}

MITRE ATT&CK:

Technique:
{mitre_info.get('technique_id')}

Technique Name:
{mitre_info.get('technique_name')}

Tactic:
{mitre_info.get('tactic')}

Generate:

1. Executive Summary
2. Risk Assessment
3. Recommended Actions
4. Investigation Steps

Keep the response professional.
"""
def build_incident_prompt(
    incident,
    mitre_info
):

    return f"""
You are a Senior SOC Analyst.

Analyze the following security incident.

Incident ID:
{incident['incident_id']}

Severity:
{incident['severity']}

Number of Events:
{incident['event_count']}

MITRE ATT&CK Techniques:
{', '.join(mitre_info['techniques'])}

MITRE ATT&CK Tactics:
{', '.join(mitre_info['tactics'])}

Technique Names:
{', '.join(mitre_info['technique_names'])}

Generate:

1. Executive Summary
2. Attack Analysis
3. Risk Assessment
4. Recommended Actions
5. Investigation Steps

Write professionally.
"""
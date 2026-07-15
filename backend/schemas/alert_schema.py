# This is the contract between the agent and the dashboard
OUTPUT_SCHEMA = {
    "alert_id": str,
    "severity": str,           # Critical / High / Medium / Low
    "risk_score": int,         # 0–100
    "risk_breakdown": dict,    # {factor: score} — explainable
    "mitre_techniques": list,  # ["T1003", "T1059.001"]
    "mitre_tactics": list,
    "evidence": list,          # list of strings
    "recommended_action": str, # "Isolate Host" / "Force Password Reset" etc
    "reasoning_summary": str,
    "analyst_decision": None,  # filled in by human later
    "llm_report": str,         # persisted full analyst report text
    "timestamp": str           # normalized event time / generation time
}


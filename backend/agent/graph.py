import json
import re
from typing import TypedDict, List, Dict, Any, Optional
import uuid

from langgraph.graph import StateGraph, START, END

# Import existing helpers
from backend.detection.threat_scorer import calculate_severity
from backend.mitre.mitre_mapper import map_to_mitre
from backend.mitre.incident_mitre_mapper import aggregate_mitre
from backend.llm.prompt_builder import build_prompt
from backend.llm.incident_prompt_builder import build_incident_prompt
from backend.llm.client import call_llm
import os
import joblib

# Load anomaly detection model at app startup
MODEL_PATH = "backend/models/anomaly_detector.pkl"
METADATA_PATH = "backend/models/process_freq.pkl"

isolation_model = None
process_freq = {}

if os.path.exists(MODEL_PATH) and os.path.exists(METADATA_PATH):
    try:
        # Load from pkl once
        isolation_model = joblib.load(MODEL_PATH)
        process_freq = joblib.load(METADATA_PATH)
    except Exception as e:
        print(f"[WARNING] Failed to load anomaly detector model: {e}")


# Define the Graph State Schema
class AgentState(TypedDict):
    # Inputs
    logs: List[Dict[str, Any]]
    incident_id: str

    # Intermediate fields
    mitre_info: Dict[str, Any]
    severity: str
    risk_score: int
    risk_breakdown: Dict[str, int]
    evidence: List[str]

    # LLM outputs
    llm_report: str
    recommended_action: str
    reasoning_summary: str

    # Output contract
    output: Dict[str, Any]


# Node 1: MITRE Mapping Node
def map_mitre_node(state: AgentState) -> Dict[str, Any]:
    logs = state.get("logs") or []
    if len(logs) > 1:
        mitre_info = aggregate_mitre(logs)
    else:
        log = logs[0] if logs else {}
        mitre_info = map_to_mitre(log)

    return {
        "mitre_info": mitre_info
    }


# Node 2: Threat Scoring & Severity Node
def score_threat_node(state: AgentState) -> Dict[str, Any]:
    logs = state.get("logs") or []

    highest_score = 0
    highest_breakdown = {}
    highest_evidence = []

    for log in logs:
        event_id = log.get("event_id")
        process = str(log.get("process_name") or "").lower()
        command = str(log.get("command_line") or "").lower()

        score = 0
        breakdown = {}
        evidence = []

        # Suspicious Event IDs
        if event_id == 4688:
            score += 30
            breakdown["suspicious_event_id"] = 30
            evidence.append("Suspicious Event ID 4688: Process Creation (Score +30)")
        elif event_id == 1102:
            score += 40
            breakdown["suspicious_event_id"] = 40
            evidence.append("Suspicious Event ID 1102: Audit Logs Cleared (Score +40)")

        # Suspicious Tools
        if "mimikatz" in process:
            score += 50
            breakdown["suspicious_tool"] = 50
            evidence.append("Suspicious Tool Detected in Process Name: mimikatz (Score +50)")
        if "sharpview" in process:
            score += 40
            breakdown["suspicious_tool"] = 40
            evidence.append("Suspicious Tool Detected in Process Name: sharpview (Score +40)")

        # Suspicious Commands
        if "powershell" in command:
            score += 20
            breakdown["suspicious_command"] = 20
            evidence.append("Powershell Command Execution (Score +20)")
        if "encodedcommand" in command:
            score += 40
            breakdown["suspicious_command"] = 40
            evidence.append("Encoded command execution: encodedcommand (Score +40)")

        if score > highest_score:
            highest_score = min(score, 100)
            highest_breakdown = breakdown
            highest_evidence = evidence

    # ML Anomaly Detector Integration
    if logs and isolation_model is not None:
        try:
            from backend.detection.train_anomaly_detector import extract_incident_features, features_to_vector
            feats = extract_incident_features(logs, process_freq)
            vec = features_to_vector(feats)
            anomaly_score = float(isolation_model.decision_function([vec])[0])
            print(f"[DEBUG ML Score] Incident: {state.get('incident_id')} | Score: {anomaly_score:.4f}")
            
            if anomaly_score < -0.15:
                highest_score = min(highest_score + 15, 100)
                highest_breakdown["ml_anomaly_signal"] = 15
                highest_evidence.append(f"ML anomaly detector flagged unusual behavior pattern (score {anomaly_score:.2f})")
        except Exception:
            pass

    # Map to final severity
    severity = "Low"
    if highest_score >= 80:
        severity = "Critical"
    elif highest_score >= 50:
        severity = "High"
    elif highest_score >= 20:
        severity = "Medium"

    # If no specific patterns matched, fallback to general calculate_severity check
    if not highest_evidence and logs:
        fallback_sev = calculate_severity(logs[0])
        severity = fallback_sev
        highest_evidence = ["No specific suspicious pattern matches detected."]

    return {
        "severity": severity,
        "risk_score": highest_score,
        "risk_breakdown": highest_breakdown,
        "evidence": highest_evidence if highest_evidence else ["No log data provided."]
    }


# Node 3: LLM Analysis Node
def llm_analysis_node(state: AgentState) -> Dict[str, Any]:
    logs = state.get("logs") or []
    mitre_info = state.get("mitre_info") or {}
    severity = state.get("severity") or "Low"

    # Build appropriate prompt based on logs count
    if len(logs) > 1:
        incident_data = {
            "incident_id": state.get("incident_id") or f"inc_{uuid.uuid4().hex[:8]}",
            "severity": severity,
            "event_count": len(logs)
        }
        agg_mitre = {
            "techniques": mitre_info.get("techniques") or [],
            "tactics": mitre_info.get("tactics") or [],
            "technique_names": mitre_info.get("technique_names") or []
        }
        prompt = build_incident_prompt(incident_data, agg_mitre)
    else:
        log = logs[0] if logs else {}
        incident_data = {
            "event_id": log.get("event_id"),
            "hostname": log.get("hostname"),
            "username": log.get("username"),
            "process": log.get("process_name"),
            "severity": severity,
            "attack_category": log.get("attack_category")
        }
        if isinstance(mitre_info, list):
            single_mitre = {
                "technique_id": ", ".join(m.get("technique_id", "Unknown") for m in mitre_info),
                "technique_name": ", ".join(m.get("technique_name", "Unknown") for m in mitre_info),
                "tactic": ", ".join(sorted(list(set(m.get("tactic", "Unknown") for m in mitre_info))))
            }
        else:
            single_mitre = {
                "technique_id": mitre_info.get("technique_id") or "Unknown",
                "technique_name": mitre_info.get("technique_name") or "Unknown",
                "tactic": mitre_info.get("tactic") or "Unknown"
            }
        prompt = build_prompt(incident_data, single_mitre)

    # Call main LLM analysis
    llm_report = call_llm(prompt)

    # Fast secondary LLM call to get structured JSON recommended action & reasoning summary
    parse_prompt = f"""
Given the following SOC analyst report, parse it and extract:
1. Recommended Action (a single direct instruction, e.g. "Isolate Host", "Force Password Reset", "Block IP Address", "Investigate Process", or "No Action Required").
2. Reasoning Summary (a short 1-2 sentence high-level summary of why the action is recommended).

Return the result as a raw JSON object with keys:
"recommended_action"
"reasoning_summary"

Do not include any explanation, conversational text, or markdown code fence blocks in the output. Just the raw JSON.

Report:
{llm_report}
"""
    parse_response = call_llm(parse_prompt)

    recommended_action = "Investigate Process"
    reasoning_summary = "Suspicious telemetry detected."

    try:
        # Strip any markdown wrappers
        cleaned = parse_response.strip()
        if cleaned.startswith("```json"):
            cleaned = cleaned[7:]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        cleaned = cleaned.strip()

        parsed = json.loads(cleaned)
        recommended_action = parsed.get("recommended_action") or recommended_action
        reasoning_summary = parsed.get("reasoning_summary") or reasoning_summary
    except Exception:
        # Regex extraction fallback
        action_match = re.search(r'"recommended_action"\s*:\s*"([^"]+)"', parse_response)
        if action_match:
            recommended_action = action_match.group(1)
        summary_match = re.search(r'"reasoning_summary"\s*:\s*"([^"]+)"', parse_response)
        if summary_match:
            reasoning_summary = summary_match.group(1)

    return {
        "llm_report": llm_report,
        "recommended_action": recommended_action,
        "reasoning_summary": reasoning_summary
    }


# Node 4: Finalize Node
def finalize_alert_node(state: AgentState) -> Dict[str, Any]:
    mitre_info = state.get("mitre_info") or []

    # Standardize mitre tactics & techniques lists
    if isinstance(mitre_info, dict) and "techniques" in mitre_info:
        mitre_techniques = mitre_info["techniques"]
        mitre_tactics = mitre_info["tactics"]
    elif isinstance(mitre_info, list):
        mitre_techniques = [m.get("technique_id") for m in mitre_info if m.get("technique_id") and m.get("technique_id") != "Unknown"]
        mitre_tactics = list(set(m.get("tactic") for m in mitre_info if m.get("tactic") and m.get("tactic") != "Unknown"))
    else:
        tech_id = mitre_info.get("technique_id")
        tactic_name = mitre_info.get("tactic")
        mitre_techniques = [tech_id] if tech_id and tech_id != "Unknown" else []
        mitre_tactics = [tactic_name] if tactic_name and tactic_name != "Unknown" else []

    # Get timestamp from the first log or fallback
    logs = state.get("logs") or []
    timestamp = "Unknown"
    if logs:
        timestamp = logs[0].get("timestamp") or "Unknown"
    else:
        import datetime
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

    output = {
        "alert_id": state.get("incident_id") or f"alert_{uuid.uuid4().hex[:8]}",
        "severity": state.get("severity") or "Low",
        "risk_score": state.get("risk_score") or 0,
        "risk_breakdown": state.get("risk_breakdown") or {},
        "mitre_techniques": mitre_techniques,
        "mitre_tactics": mitre_tactics,
        "evidence": state.get("evidence") or [],
        "recommended_action": state.get("recommended_action") or "Investigate Process",
        "reasoning_summary": state.get("reasoning_summary") or "Alert compiled by SOC agent state machine.",
        "analyst_decision": None,
        "llm_report": state.get("llm_report") or "",
        "timestamp": str(timestamp)
    }

    return {
        "output": output
    }


# Build and Compile the LangGraph state machine
workflow = StateGraph(AgentState)  # type: ignore

workflow.add_node("map_mitre", map_mitre_node)
workflow.add_node("score_threat", score_threat_node)
workflow.add_node("llm_analysis", llm_analysis_node)
workflow.add_node("finalize_alert", finalize_alert_node)

workflow.add_edge(START, "map_mitre")
workflow.add_edge("map_mitre", "score_threat")
workflow.add_edge("score_threat", "llm_analysis")
workflow.add_edge("llm_analysis", "finalize_alert")
workflow.add_edge("finalize_alert", END)

app = workflow.compile()

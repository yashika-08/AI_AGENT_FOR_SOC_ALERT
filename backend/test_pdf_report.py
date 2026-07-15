from backend.database.mongo import (
    logs_collection
)

from backend.correlation.correlator import (
    correlate_events
)

from backend.correlation.incident_builder import (
    build_incident
)

from backend.mitre.incident_mitre_mapper import (
    aggregate_mitre
)

from backend.llm.incident_prompt_builder import (
    build_incident_prompt
)

from backend.llm.client import (
    call_llm
)

from backend.reports.pdf_generator import (
    generate_pdf
)


import sys

logs = []
try:
    print("Attempting to fetch logs from MongoDB...")
    logs = list(
        logs_collection.find(
            {},
            {"_id": 0}
        ).limit(5000)
    )
except Exception as e:
    print(f"[WARNING] MongoDB connection not available: {type(e).__name__}")

if not logs:
    print("Falling back to offline local JSONL files for verification testing...")
    import glob
    from backend.parsers.jsonl_parser import load_jsonl
    from backend.parsers.normalizer import normalize_log

    jsonl_files = glob.glob("datasets/sysmon/execution/*.jsonl")
    if not jsonl_files:
        print("[FAIL] No offline JSONL log files found under datasets/sysmon/execution/")
        sys.exit(1)

    print(f"Loading logs from offline file: {jsonl_files[0]}")
    raw_logs = load_jsonl(jsonl_files[0])
    logs = [normalize_log(log, "execution") for log in raw_logs]

if not logs:
    print("[FAIL] No logs could be loaded.")
    sys.exit(1)

groups = correlate_events(logs)

first_key = list(groups.keys())[0]

incident = build_incident(
    first_key,
    groups[first_key]
)

mitre_info = aggregate_mitre(
    groups[first_key]
)

prompt = build_incident_prompt(
    incident,
    mitre_info
)

report = call_llm(
    prompt
)

generate_pdf(
    incident,
    mitre_info,
    report,
    "incident_report.pdf"
)

print(
    "PDF Generated Successfully"
)
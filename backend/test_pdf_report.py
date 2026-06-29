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

from backend.llm.incident_analyzer import (
    analyze_incident
)

from backend.reports.pdf_generator import (
    generate_pdf
)


logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(5000)
)

groups = correlate_events(logs)

first_key = list(groups.keys())[0]

incident = build_incident(
    first_key,
    groups[first_key]
)

mitre_info = aggregate_mitre(
    groups[first_key]
)

report = analyze_incident(
    incident,
    mitre_info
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
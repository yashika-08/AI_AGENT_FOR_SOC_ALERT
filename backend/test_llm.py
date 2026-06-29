from backend.database.mongo import (
    logs_collection
)

from backend.correlation.incident_generator import (
    create_incident
)

from backend.mitre.mitre_mapper import (
    map_to_mitre
)

from backend.llm.soc_analyst import (
    analyze_incident
)

from backend.correlation.incident_selector import (
    get_high_priority_incident
)

log = get_high_priority_incident()

incident = create_incident(log)

mitre_info = map_to_mitre(log)

report = analyze_incident(
    incident,
    mitre_info
)

print(report)
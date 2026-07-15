from backend.database.mongo import (
    logs_collection
)

from backend.correlation.incident_generator import (
    create_incident
)

from backend.mitre.mitre_mapper import (
    map_to_mitre
)

from backend.llm.prompt_builder import (
    build_prompt
)

from backend.llm.client import (
    call_llm
)

from backend.correlation.incident_selector import (
    get_high_priority_incident
)

log = get_high_priority_incident()

incident = create_incident(log)

mitre_info = map_to_mitre(log)

if isinstance(mitre_info, list):
    single_mitre = {
        "technique_id": ", ".join(m.get("technique_id", "Unknown") for m in mitre_info),
        "technique_name": ", ".join(m.get("technique_name", "Unknown") for m in mitre_info),
        "tactic": ", ".join(sorted(list(set(m.get("tactic", "Unknown") for m in mitre_info))))
    }
else:
    single_mitre = mitre_info

prompt = build_prompt(
    incident,
    single_mitre
)

report = call_llm(
    prompt
)

print(report)
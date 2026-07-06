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

prompt = build_prompt(
    incident,
    mitre_info
)

report = call_llm(
    prompt
)

print(report)
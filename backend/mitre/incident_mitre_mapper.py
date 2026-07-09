
from backend.mitre.mitre_mapper import map_to_mitre


def aggregate_mitre(logs):

    techniques = set()
    technique_names = set()
    tactics = set()

    for log in logs:

        results = map_to_mitre(log)

        for result in results:

            if result.get("technique_id") != "Unknown":

                techniques.add(
                    result["technique_id"]
                )

                technique_names.add(
                    result["technique_name"]
                )

                tactics.add(
                    result["tactic"]
                )

    return {
        "techniques": list(techniques),
        "technique_names": list(technique_names),
        "tactics": list(tactics)
    }
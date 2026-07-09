from backend.database.mongo import logs_collection

from backend.mitre.mitre_mapper import (
    map_to_mitre
)

logs = list(
    logs_collection.find(
        {},
        {"_id": 0}
    ).limit(50)
)

for log in logs:

    results = map_to_mitre(log)

    for result in results:

        if result["technique_id"] != "Unknown":

            print("\nFound Mapping:")
            print(result)
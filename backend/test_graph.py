import glob
from backend.database.mongo import logs_collection
from backend.correlation.correlator import correlate_events
from backend.agent.graph import app
from backend.schemas.alert_schema import OUTPUT_SCHEMA


def verify_schema(output_dict):
    print("\n--- Verifying Output Schema Contract ---")
    for key, expected_type in OUTPUT_SCHEMA.items():
        if key not in output_dict:
            print(f"[FAIL] Missing key in output: {key}")
            return False

        value = output_dict[key]

        if expected_type is None:
            if value is not None:
                print(f"[FAIL] Expected None for key '{key}', got {type(value)}")
                return False
        else:
            if not isinstance(value, expected_type):
                print(f"[FAIL] Type mismatch for '{key}': expected {expected_type}, got {type(value)}")
                return False

        print(f"[OK] Key '{key}': Matches Type {expected_type}")

    return True


def run_graph_test():
    logs = []
    try:
        print("Attempting to fetch logs from MongoDB...")
        logs = list(logs_collection.find({}, {"_id": 0}).limit(5000))
    except Exception as e:
        print(f"[WARNING] MongoDB connection not available: {type(e).__name__}")

    if not logs:
        print("Falling back to offline local JSONL files for verification testing...")
        from backend.parsers.jsonl_parser import load_jsonl
        from backend.parsers.normalizer import normalize_log

        jsonl_files = glob.glob("datasets/sysmon/execution/*.jsonl")
        if not jsonl_files:
            print("[FAIL] No offline JSONL log files found under datasets/sysmon/execution/")
            return

        print(f"Loading logs from offline file: {jsonl_files[0]}")
        raw_logs = load_jsonl(jsonl_files[0])
        # Normalize the offline raw logs
        logs = [normalize_log(log, "execution") for log in raw_logs]

    if not logs:
        print("[FAIL] No logs could be loaded from either MongoDB or JSONL files.")
        return

    print("Correlating events into incidents...")
    groups = correlate_events(logs)
    if not groups:
        print("[FAIL] No correlated event groups found.")
        return

    first_key = list(groups.keys())[0]
    incident_logs = groups[first_key]

    # Limit to first 10 logs for a reasonably fast LLM call
    incident_logs = incident_logs[:10]

    print(f"Running LangGraph state machine for incident: {first_key}...")
    initial_state = {
        "logs": incident_logs,
        "incident_id": first_key
    }

    result = app.invoke(initial_state)

    print("\n--- LangGraph Execution Result ---")
    output = result.get("output")
    if not output:
        print("[FAIL] Error: Graph returned no output!")
        return

    import pprint
    pprint.pprint(output)

    is_valid = verify_schema(output)
    if is_valid:
        print("\n[SUCCESS] LangGraph state machine runs and conforms to output schema contract!")
    else:
        print("\n[FAIL] LangGraph output does not conform to the schema contract.")


if __name__ == "__main__":
    run_graph_test()

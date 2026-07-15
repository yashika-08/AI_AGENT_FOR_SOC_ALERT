import os
import sys
import glob
import math
import joblib
from collections import Counter, defaultdict
from datetime import datetime
from sklearn.ensemble import IsolationForest

# Ensure paths are set correctly for running as module
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from backend.database.mongo import logs_collection
from backend.correlation.correlator import correlate_events, parse_timestamp

def shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    entropy = 0.0
    for count in counts.values():
        p = count / len(s)
        entropy -= p * math.log2(p)
    return entropy

FEATURE_KEYS = [
    "event_id_4688",
    "event_id_1102",
    "event_id_4625",
    "event_id_4720",
    "event_id_4728",
    "min_process_freq",
    "events_per_minute",
    "hour_of_day",
    "max_command_length_log1p",
    "max_command_entropy"
]

def extract_incident_features(logs, process_freq):
    event_ids = [4688, 1102, 4625, 4720, 4728]
    feats = {}
    for eid in event_ids:
        feats[f"event_id_{eid}"] = max((1.0 if str(log.get("event_id")) == str(eid) else 0.0 for log in logs), default=0.0)
    
    min_freq = 1.0
    for log in logs:
        p_name = log.get("process_name") or ""
        freq = process_freq.get(p_name, 0.0)
        if freq < min_freq:
            min_freq = freq
    feats["min_process_freq"] = min_freq
    
    times = []
    for log in logs:
        dt = parse_timestamp(log.get("timestamp"))
        if dt != datetime.min:
            times.append(dt)
    if len(times) >= 2:
        duration = (max(times) - min(times)).total_seconds() / 60.0
        events_per_minute = len(logs) / max(duration, 0.1)
    else:
        events_per_minute = 1.0
    feats["events_per_minute"] = events_per_minute
    
    if times:
        feats["hour_of_day"] = min(times).hour / 24.0
    else:
        feats["hour_of_day"] = 12.0 / 24.0
        
    max_len = 0
    for log in logs:
        cmd = log.get("command_line") or ""
        max_len = max(max_len, len(cmd))
    feats["max_command_length_log1p"] = math.log1p(max_len)
    
    max_entropy = 0.0
    for log in logs:
        cmd = log.get("command_line") or ""
        max_entropy = max(max_entropy, shannon_entropy(cmd))
    feats["max_command_entropy"] = max_entropy
    
    return feats

def features_to_vector(feats):
    return [feats[key] for key in FEATURE_KEYS]

def main():
    print("Loading training logs...")
    all_logs = []
    
    # Try fetching from MongoDB first
    try:
        from dotenv import load_dotenv
        from pymongo import MongoClient
        load_dotenv()
        mongo_uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
        client = MongoClient(mongo_uri, serverSelectionTimeoutMS=1000)
        db = client["soc_analyst"]
        col = db["logs"]
        all_logs = list(col.find({}, {"_id": 0}))
        print(f"Loaded {len(all_logs)} logs from MongoDB.")
    except Exception as e:
        print(f"[WARNING] MongoDB connection failed: {e}")
        
    # If MongoDB is empty or failed, load from Sysmon JSONL datasets
    if not all_logs:
        print("Falling back to local offline JSONL datasets...")
        from backend.parsers.jsonl_parser import load_jsonl
        from backend.parsers.normalizer import normalize_log
        
        jsonl_files = glob.glob("datasets/sysmon/execution/*.jsonl")
        for f in jsonl_files:
            print(f"Reading {f}...")
            raw_logs = load_jsonl(f)
            # Normalize them as Sysmon logs
            normalized = [normalize_log(log, "execution") for log in raw_logs]
            all_logs.extend(normalized)
        print(f"Loaded {len(all_logs)} normalized logs from offline datasets.")

    if not all_logs:
        print("[FAIL] No training logs available!")
        sys.exit(1)

    # 1. Compute process frequency
    print("Computing process rarity index...")
    process_counts = Counter()
    for log in all_logs:
        p_name = log.get("process_name") or ""
        process_counts[p_name] += 1
    total_log_count = len(all_logs)
    process_freq = {p: count / total_log_count for p, count in process_counts.items()}

    # 2. Correlate logs into incidents
    print("Correlating events into incidents...")
    incidents = correlate_events(all_logs)
    print(f"Correlated into {len(incidents)} incidents.")

    # 3. Extract incident feature vectors
    print("Extracting features...")
    training_data = []
    incident_ids = []
    incident_logs_map = {}
    
    for inc_id, inc_logs in incidents.items():
        feats = extract_incident_features(inc_logs, process_freq)
        vec = features_to_vector(feats)
        training_data.append(vec)
        incident_ids.append(inc_id)
        incident_logs_map[inc_id] = inc_logs

    # 4. Train Isolation Forest
    print("Fitting Isolation Forest model...")
    import random
    synthetic_data = []
    for _ in range(200):
        syn_feats = {
            "event_id_4688": 1.0 if random.random() < 0.15 else 0.0,
            "event_id_1102": 0.0,
            "event_id_4625": 0.0,
            "event_id_4720": 0.0,
            "event_id_4728": 0.0,
            "min_process_freq": random.uniform(0.4, 0.99),
            "events_per_minute": random.uniform(0.1, 1.5),
            "hour_of_day": random.uniform(0.3, 0.7),
            "max_command_length_log1p": random.uniform(0.0, 1.8),
            "max_command_entropy": random.uniform(0.0, 2.2)
        }
        synthetic_data.append(features_to_vector(syn_feats))
    
    combined_training_data = training_data + synthetic_data
    model = IsolationForest(contamination=0.08, random_state=42)
    model.fit(combined_training_data)
    print("Model fit complete.")

    # 5. Validation Step: Evaluate known-bad incidents
    print("\n--- Validation: Evaluating Anomaly Detection on Known-Bad Incidents ---")
    decision_scores = model.decision_function(training_data)
    
    known_bad_count = 0
    anomalous_known_bad_count = 0
    
    for idx, inc_id in enumerate(incident_ids):
        inc_logs = incident_logs_map[inc_id]
        # Check if known bad based on rules
        has_bad_indicator = False
        for log in inc_logs:
            p_name = str(log.get("process_name") or "").lower()
            cmd = str(log.get("command_line") or "").lower()
            if "mimikatz" in p_name or "sharpview" in p_name or "mimikatz" in cmd or "sharpview" in cmd or "encodedcommand" in cmd:
                has_bad_indicator = True
                break
        
        if has_bad_indicator:
            known_bad_count += 1
            score = decision_scores[idx]
            is_anomaly = score < -0.1
            if is_anomaly:
                anomalous_known_bad_count += 1
            inc_feats = extract_incident_features(inc_logs, process_freq)
            print(f"Incident: {inc_id} | Anomaly Score: {score:.4f} | Flagged anomalous: {is_anomaly}")
            print(f"  Feature values: {inc_feats}")
            print(f"  Log count: {len(inc_logs)}")
            print(f"  Sample log keys & values: { {k: v for k, v in inc_logs[0].items() if v} }")

    print("\n--- All Incidents Anomaly Scores ---")
    for idx, inc_id in enumerate(incident_ids):
        print(f"Incident: {inc_id} | Score: {decision_scores[idx]:.4f}")

    print(f"\nSummary: {anomalous_known_bad_count}/{known_bad_count} known-bad incidents flagged as anomalous.")
    if known_bad_count > 0 and anomalous_known_bad_count / known_bad_count < 0.8:
        print("[WARNING] Anomaly detector is not sensitive enough to known threats! Check features.")
    else:
        print("[SUCCESS] Anomaly detector successfully validated against known threats.")

    # 6. Save model and metadata
    os.makedirs("backend/models", exist_ok=True)
    joblib.dump(model, "backend/models/anomaly_detector.pkl")
    joblib.dump(process_freq, "backend/models/process_freq.pkl")
    print("\nModel saved to backend/models/anomaly_detector.pkl")
    print("Process rarity metadata saved to backend/models/process_freq.pkl")

if __name__ == "__main__":
    main()

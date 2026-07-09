from collections import defaultdict
from datetime import datetime


def parse_timestamp(ts_str):
    if not ts_str:
        return datetime.min
    ts_str = str(ts_str).strip()
    
    # Strip trailing 'Z' if present
    if ts_str.endswith('Z'):
        ts_str = ts_str[:-1]
    
    try:
        return datetime.fromisoformat(ts_str)
    except Exception:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(ts_str, fmt)
            except ValueError:
                continue
        return datetime.min


def correlate_events(logs):
    raw_groups = defaultdict(list)
    for log in logs:
        hostname = log.get("hostname") or "unknown_host"
        username = log.get("username") or "unknown_user"
        raw_groups[(hostname, username)].append(log)

    incidents = {}
    time_window = 10 * 60  # 10 minutes in seconds

    for (hostname, username), group_logs in raw_groups.items():
        sorted_logs = sorted(group_logs, key=lambda l: parse_timestamp(l.get("timestamp")))
        
        current_subgroup = []
        subgroup_index = 0
        
        for log in sorted_logs:
            if not current_subgroup:
                current_subgroup.append(log)
            else:
                last_log = current_subgroup[-1]
                last_time = parse_timestamp(last_log.get("timestamp"))
                curr_time = parse_timestamp(log.get("timestamp"))
                
                gap = (curr_time - last_time).total_seconds()
                if gap > time_window:
                    key = f"{hostname}_{username}_inc{subgroup_index}"
                    incidents[key] = current_subgroup
                    current_subgroup = [log]
                    subgroup_index += 1
                else:
                    current_subgroup.append(log)
                    
        if current_subgroup:
            key = f"{hostname}_{username}_inc{subgroup_index}"
            incidents[key] = current_subgroup

    return incidents
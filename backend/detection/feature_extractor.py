import pandas as pd


def extract_features(logs):

    features = []

    for log in logs:

        features.append(
            {
                "event_id":
                    log.get("event_id", 0) or 0,

                "has_process":
                    1 if log.get("process_name")
                    else 0,

                "has_command":
                    1 if log.get("command_line")
                    else 0,

                "username_present":
                    1 if log.get("username")
                    else 0
            }
        )

    return pd.DataFrame(features)
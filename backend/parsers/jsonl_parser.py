import json


def load_jsonl(file_path):

    logs = []

    with open(file_path, "r", encoding="utf-8") as f:

        for line in f:

            line = line.strip()

            if line:

                logs.append(
                    json.loads(line)
                )

    return logs
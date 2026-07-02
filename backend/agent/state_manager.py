import json
from pathlib import Path

STATE_FILE = Path(
    "backend/agent/state.json"
)


def get_last_record():

    with open(
        STATE_FILE,
        "r"
    ) as f:

        data = json.load(f)

    return data["last_record"]


def save_last_record(
    record
):

    with open(
        STATE_FILE,
        "w"
    ) as f:

        json.dump(
            {
                "last_record": record
            },
            f
        )
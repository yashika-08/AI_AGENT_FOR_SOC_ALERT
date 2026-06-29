from backend.agent.windows_collector import (
    get_recent_events
)

from backend.database.mongo import (
    logs_collection
)


def ingest_live_logs():

    logs = get_recent_events(
        limit=50
    )

    if logs:

        logs_collection.insert_many(
            logs
        )

        print(
            f"Inserted {len(logs)} live logs"
        )


if __name__ == "__main__":

    ingest_live_logs()
from pathlib import Path

from backend.parsers.jsonl_parser import load_jsonl
from backend.parsers.normalizer import normalize_log
from backend.database.mongo import logs_collection


# Project Root
DATASET_PATH = Path("datasets/sysmon")


def process_folder(folder_name):

    folder = DATASET_PATH / folder_name

    print(f"\nChecking folder: {folder}")

    if not folder.exists():
        print(f"Folder not found: {folder}")
        return

    files = list(folder.glob("*.jsonl"))

    print(f"Found {len(files)} files")

    for file in files:

        print(f"\nProcessing: {file.name}")

        try:

            raw_logs = load_jsonl(file)

            normalized_logs = []

            for log in raw_logs:

                normalized_logs.append(
                    normalize_log(
                        log,
                        folder_name
                    )
                )

            if normalized_logs:

                logs_collection.insert_many(
                    normalized_logs
                )

                print(
                    f"Inserted {len(normalized_logs)} logs"
                )

            else:

                print(
                    f"No logs found in {file.name}"
                )

        except Exception as e:

            print(
                f"Error processing {file.name}"
            )

            print(e)


if __name__ == "__main__":

    print("Starting Log Ingestion...")

    process_folder("execution")
    process_folder("credential_access")
    process_folder("privilege_escalation")

    print("\nLog Ingestion Complete")
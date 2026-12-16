import argparse
from datetime import UTC, datetime
import fcntl
import json
import os
from pathlib import Path
import selectors
import sqlite3
import sys

from .archive import create_snapshot, snapshots, verify_snapshot
from .domain import SERVICES


def append_log(path: Path, record: dict) -> None:
    entry = {"time_utc": datetime.now(UTC).isoformat(), **record}
    with path.open("a") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def run(service: str, data_dir: Path, source: Path) -> None:
    archive = data_dir / "archive"
    log = data_dir / "logs" / f"{service}.jsonl"
    with (data_dir / f"{service}.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        database = sqlite3.connect(
            (data_dir / "state.db").as_uri() + "?mode=ro", uri=True
        )
        selector = selectors.DefaultSelector()
        selector.register(sys.stdin.buffer, selectors.EVENT_READ)
        print("READY", flush=True)
        try:
            while True:
                try:
                    if service == "backup-agent":
                        append_log(log, create_snapshot(source, archive))
                    else:
                        for directory in snapshots(archive):
                            for record in verify_snapshot(directory):
                                append_log(log, record)
                except (OSError, ValueError, sqlite3.Error) as error:
                    append_log(log, {"status": "ERROR", "error": str(error)})
                interval = database.execute(
                    "SELECT interval FROM service_config WHERE service = ?",
                    (service,),
                ).fetchone()[0]
                if selector.select(interval) and not os.read(0, 4096):
                    return
        finally:
            selector.close()
            database.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("service", choices=SERVICES)
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--source-dir", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    run(args.service, args.data_dir.resolve(), args.source_dir.resolve())


if __name__ == "__main__":
    main()

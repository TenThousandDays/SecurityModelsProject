import argparse
from datetime import UTC, datetime
import grp
import os
from pathlib import Path


SOURCE = Path("/srv/secmod/source/document.txt")
ARCHIVE = Path("/var/lib/secmod/archive")


def update_document():
    temporary = SOURCE.with_suffix(".new")
    text = f"Project document: {datetime.now(UTC).isoformat()}\n"
    temporary.write_text(text)
    os.chown(temporary, 0, grp.getgrnam("secmodd").gr_gid)
    temporary.chmod(0o640)
    temporary.replace(SOURCE)
    print(SOURCE)


def corrupt_copy():
    versions = sorted(
        path for path in ARCHIVE.iterdir()
        if path.is_dir() and not path.name.startswith(".")
    )
    if not versions:
        raise SystemExit("Start backup-agent and wait for a snapshot")
    document = versions[-1] / "files/document.txt"
    with document.open("ab") as stream:
        stream.write(b"\nCORRUPTED\n")
    print(document)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("update", "corrupt"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo")
    if args.action == "update":
        update_document()
    else:
        corrupt_copy()


if __name__ == "__main__":
    main()

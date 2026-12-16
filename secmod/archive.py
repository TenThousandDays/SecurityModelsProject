from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat


def open_regular(path: Path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise OSError(f"Not a regular file: {path.name}")
    return os.fdopen(descriptor, "rb")


def file_digest(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with open_regular(path) as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def read_manifest(directory: Path) -> dict:
    with open_regular(directory / "manifest.json") as stream:
        data = json.load(stream)
    if not isinstance(data, dict) or set(data) != {
        "version_id", "created_at", "files"
    }:
        raise ValueError("Invalid manifest fields")
    if (
        data["version_id"] != directory.name
        or not isinstance(data["files"], list)
    ):
        raise ValueError("Invalid version")
    datetime.fromisoformat(data["created_at"])
    names = set()
    for entry in data["files"]:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"name", "size", "sha256"}
        ):
            raise ValueError("Invalid file entry")
        name = entry["name"]
        if (
            not isinstance(name, str) or not name or name in {".", ".."}
            or "/" in name or "\x00" in name or name in names
            or type(entry["size"]) is not int or entry["size"] < 0
            or not isinstance(entry["sha256"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"])
        ):
            raise ValueError("Invalid file metadata")
        names.add(name)
    return data


def snapshots(archive: Path) -> list[Path]:
    return sorted(
        path for path in archive.iterdir()
        if not path.name.startswith(".")
        and path.is_dir() and not path.is_symlink()
    )


def create_snapshot(source: Path, archive: Path) -> dict:
    archive.mkdir(mode=0o700, parents=True, exist_ok=True)
    version = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
    temporary = archive / f".tmp-{version}"
    files_dir = temporary / "files"
    files_dir.mkdir(mode=0o700, parents=True)
    entries = []
    skipped = []
    try:
        for path in sorted(source.iterdir()):
            if not stat.S_ISREG(path.lstat().st_mode):
                skipped.append(path.name)
                continue
            digest = hashlib.sha256()
            size = 0
            with open_regular(path) as stream:
                with (files_dir / path.name).open("xb") as target:
                    for chunk in iter(lambda: stream.read(65536), b""):
                        target.write(chunk)
                        digest.update(chunk)
                        size += len(chunk)
            entries.append({"name": path.name, "size": size,
                            "sha256": digest.hexdigest()})
        previous = snapshots(archive)
        if previous and read_manifest(previous[-1])["files"] == entries:
            return {"status": "UNCHANGED", "skipped": skipped}
        manifest = {
            "version_id": version, "created_at": datetime.now(UTC).isoformat(),
            "files": entries,
        }
        with (temporary / "manifest.json").open("x") as stream:
            json.dump(manifest, stream, ensure_ascii=False)
        temporary.rename(archive / version)
        return {"status": "CREATED", "version": version, "skipped": skipped}
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def verify_snapshot(directory: Path) -> list[dict]:
    try:
        manifest = read_manifest(directory)
    except (OSError, ValueError, TypeError):
        return [{"status": "INVALID_MANIFEST", "version": directory.name}]
    result = []
    files = directory / "files"
    if files.is_symlink() or not files.is_dir():
        return [{"status": "MISSING", "version": directory.name}]
    for entry in manifest["files"]:
        path = files / entry["name"]
        try:
            actual = file_digest(path)
            status = (
                "OK" if actual == (entry["size"], entry["sha256"])
                else "MODIFIED"
            )
        except FileNotFoundError:
            status = "MISSING"
        except OSError:
            status = "MODIFIED"
        if status != "OK":
            result.append({"status": status, "file": entry["name"]})
    expected = {entry["name"] for entry in manifest["files"]}
    result.extend(
        {"status": "UNEXPECTED", "file": path.name}
        for path in sorted(files.iterdir()) if path.name not in expected
    )
    return [
        {**record, "version": directory.name}
        for record in result or [{"status": "OK"}]
    ]

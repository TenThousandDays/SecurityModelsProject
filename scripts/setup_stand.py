import grp
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess


PROJECT = Path(__file__).resolve().parents[1]
USERS = ("lab_view", "lab_op", "lab_eng", "lab_audit", "lab_admin", "lab_dual")
MARKER = Path("/etc/secmod/installed.json")


def run(*arguments):
    subprocess.run(arguments, check=True)


def directory(path, uid, gid, mode):
    path.mkdir(parents=True, exist_ok=True)
    os.chown(path, uid, gid)
    path.chmod(mode)


def create_accounts():
    if MARKER.exists():
        recorded = json.loads(MARKER.read_text())
        for name, uid in recorded.items():
            if pwd.getpwnam(name).pw_uid != uid:
                raise SystemExit(f"UID changed: {name}")
        return
    for name in (*USERS, "secmodd"):
        try:
            pwd.getpwnam(name)
        except KeyError:
            continue
        raise SystemExit(f"Account already exists: {name}")
    for name in ("secmodd", "secmod-clients"):
        try:
            grp.getgrnam(name)
        except KeyError:
            continue
        raise SystemExit(f"Group already exists: {name}")
    run("groupadd", "--system", "secmod-clients")
    run(
        "useradd", "--system", "--user-group", "--no-create-home",
        "--shell", "/usr/sbin/nologin",
        "--groups", "secmod-clients", "secmodd",
    )
    for name in USERS:
        run(
            "useradd", "--system", "--create-home", "--user-group",
            "--shell", "/bin/bash", "--groups", "secmod-clients", name,
        )
    MARKER.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    MARKER.write_text(json.dumps({
        name: pwd.getpwnam(name).pw_uid for name in (*USERS, "secmodd")
    }))
    MARKER.chmod(0o644)


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo")
    os.umask(0o077)
    create_accounts()
    service = pwd.getpwnam("secmodd")
    clients = grp.getgrnam("secmod-clients").gr_gid
    code = Path("/opt/secmod")
    directory(code, 0, 0, 0o755)
    package = code / "secmod"
    if package.exists():
        shutil.rmtree(package)
    shutil.copytree(
        PROJECT / "secmod", package,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    for path in (code / "secmod", *(code / "secmod").rglob("*")):
        os.chown(path, 0, 0)
        path.chmod(0o755 if path.is_dir() else 0o644)
    data = Path("/var/lib/secmod")
    source = Path("/srv/secmod/source")
    directory(data, service.pw_uid, service.pw_gid, 0o700)
    directory(source.parent, 0, service.pw_gid, 0o750)
    directory(source, 0, service.pw_gid, 0o750)
    directory(Path("/run/secmod"), service.pw_uid, clients, 0o750)
    directory(MARKER.parent, 0, 0, 0o755)
    config = MARKER.parent / "stand.json"
    config.write_text(json.dumps({
        "data_dir": str(data), "source_dir": str(source),
        "socket_path": "/run/secmod/control.sock", "client_gid": clients,
    }, indent=2))
    os.chown(config, 0, service.pw_gid)
    config.chmod(0o640)
    document = source / "document.txt"
    if not document.exists():
        document.write_text("Project document: version 1\n")
        os.chown(document, 0, service.pw_gid)
        document.chmod(0o640)
    binaries = Path("/usr/local/bin")
    if not binaries.exists():
        binaries.mkdir(mode=0o755)
        binaries.chmod(0o755)
    for name, module in (("secctl", "cli"), ("secmodd", "daemon")):
        wrapper = binaries / name
        wrapper.write_text(
            '#!/bin/sh\ncd /opt/secmod || exit 4\n'
            f'exec /usr/bin/python3 -m secmod.{module} "$@"\n'
        )
        os.chown(wrapper, 0, 0)
        wrapper.chmod(0o755)
    subprocess.run(
        ["runuser", "-u", "secmodd", "--", "/usr/bin/python3", "-m",
         "secmod.seed", "--data-dir", str(data)],
        cwd=code, check=True,
    )
    print("Installed: secctl, secmodd, six laboratory users")


if __name__ == "__main__":
    os.chdir(PROJECT)
    main()

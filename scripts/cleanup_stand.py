import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import time


USERS = (
    "lab_view", "lab_op", "lab_eng", "lab_audit", "lab_admin", "lab_dual",
    "secmodd",
)
GROUPS = (*USERS, "secmod-clients")
MARKER = Path("/etc/secmod/installed.json")
DIRECTORIES = tuple(map(Path, (
    "/opt/secmod", "/var/lib/secmod", "/run/secmod", "/srv/secmod",
)))
WRAPPERS = {
    Path("/usr/local/bin") / name: (
        '#!/bin/sh\ncd /opt/secmod || exit 4\n'
        f'exec /usr/bin/python3 -m secmod.{module} "$@"\n'
    )
    for name, module in (("secctl", "cli"), ("secmodd", "daemon"))
}


def file_info(path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def lookup(function, key):
    try:
        return function(key)
    except KeyError:
        return None


def read_installation():
    if file_info(MARKER) is None:
        return None
    parent = MARKER.parent.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
        or parent.st_mode & 0o022
    ):
        raise SystemExit("Unsafe installation directory")
    descriptor = os.open(MARKER, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise SystemExit("Unsafe installation marker")
        recorded = json.load(stream)
    if (
        not isinstance(recorded, dict) or set(recorded) != set(USERS)
        or any(type(uid) is not int or uid <= 0 for uid in recorded.values())
        or len(set(recorded.values())) != len(USERS)
    ):
        raise SystemExit("Invalid installation marker")
    return recorded


def validate_installation(recorded):
    accounts = {}
    for name, uid in recorded.items():
        account = lookup(pwd.getpwnam, name)
        owner = lookup(pwd.getpwuid, uid)
        if (
            account and account.pw_uid != uid
            or owner and owner.pw_name != name
        ):
            raise SystemExit(f"UID changed or reused: {name}")
        if account:
            accounts[name] = account
    for account in pwd.getpwall():
        if account.pw_uid in recorded.values():
            if recorded.get(account.pw_name) != account.pw_uid:
                raise SystemExit(f"UID is shared with {account.pw_name}")
    for name, account in accounts.items():
        group = lookup(grp.getgrnam, name)
        if group and group.gr_gid != account.pw_gid:
            raise SystemExit(f"Primary group changed: {name}")
        if name == "secmodd":
            continue
        home = Path(account.pw_dir)
        if not home.is_absolute() or home.name != name or len(home.parts) < 3:
            raise SystemExit(f"Unexpected home directory: {home}")
        info = file_info(home)
        if info and (
            not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid
        ):
            raise SystemExit(f"Home directory owner or type changed: {home}")
    validate_groups()
    for path in (*DIRECTORIES, MARKER.parent):
        info = file_info(path)
        if info and (not stat.S_ISDIR(info.st_mode) or path.is_mount()):
            raise SystemExit(f"Unsafe stand directory: {path}")
    for path, expected in WRAPPERS.items():
        info = file_info(path)
        if info and (
            not stat.S_ISREG(info.st_mode) or path.read_text() != expected
        ):
            raise SystemExit(f"Installed command was replaced: {path}")
    return accounts


def validate_groups():
    for name in GROUPS:
        group = lookup(grp.getgrnam, name)
        if group is None:
            continue
        members = set(group.gr_mem) | {
            user.pw_name for user in pwd.getpwall()
            if user.pw_gid == group.gr_gid
        }
        if members - set(USERS):
            raise SystemExit(f"Group has unrelated users: {name}")


def run(*arguments, allow_missing=False):
    result = subprocess.run(arguments, capture_output=True, text=True)
    allowed = {0, 1} if allow_missing else {0}
    if result.returncode not in allowed:
        raise SystemExit(result.stderr.strip() or " ".join(arguments))
    return result.returncode


def wait_for_processes(uids, timeout):
    deadline = time.monotonic() + timeout
    while run(
        "pgrep", "-u", uids, "-r", "R,S,D,T,t,W,K,P,I", allow_missing=True
    ) == 0:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)
    return True


def stop_processes(recorded):
    uids = ",".join(str(uid) for uid in sorted(recorded.values()))
    for signum, timeout in (("TERM", 10), ("KILL", 5)):
        run("pkill", f"-{signum}", "-u", uids, allow_missing=True)
        if wait_for_processes(uids, timeout):
            return
    raise SystemExit("Laboratory processes are still running")


def cleanup(recorded, dry_run=False):
    accounts = validate_installation(recorded)
    if (
        not dry_run
        and os.environ.get("SUDO_UID") in {
            str(uid) for uid in recorded.values()
        }
    ):
        raise SystemExit("Run cleanup from a non-laboratory account")
    if dry_run:
        for name, uid in recorded.items():
            print(f"Stop processes: {name} (UID {uid})")
        for name, account in accounts.items():
            home = f"; remove {account.pw_dir}" if name != "secmodd" else ""
            print(f"Delete user: {name}{home}")
        for name in GROUPS:
            if lookup(grp.getgrnam, name):
                print(f"Delete group: {name}")
        for path in (*WRAPPERS, *DIRECTORIES, MARKER.parent):
            print(f"Remove: {path}")
        return
    stop_processes(recorded)
    for name, account in accounts.items():
        if name != "secmodd" and file_info(Path(account.pw_dir)):
            shutil.rmtree(account.pw_dir)
    for name in accounts:
        run("userdel", name)
    validate_groups()
    for name in GROUPS:
        if lookup(grp.getgrnam, name):
            run("groupdel", name)
    for path in WRAPPERS:
        path.unlink(missing_ok=True)
    for path in DIRECTORIES:
        if file_info(path):
            shutil.rmtree(path)
    shutil.rmtree(MARKER.parent)
    print("Stand removed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if not args.dry_run and os.geteuid() != 0:
        raise SystemExit("Run with sudo")
    try:
        recorded = read_installation()
        if recorded is None:
            print("Installation marker not found; nothing removed")
            return
        cleanup(recorded, args.dry_run)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()

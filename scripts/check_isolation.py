import json
import os
import subprocess
import sys


def as_user(user, *arguments):
    return subprocess.run(
        ["runuser", "-u", user, "--", *arguments],
        capture_output=True, text=True,
    )


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo")
    opened = as_user(
        "lab_view", "secctl", "session", "open", "--roles", "viewer"
    )
    if opened.returncode:
        raise SystemExit(opened.stdout + opened.stderr)
    response = as_user(
        "lab_view", "secctl", "services", "status", "backup-agent"
    )
    if response.returncode:
        raise SystemExit(response.stdout + response.stderr)
    pid = json.loads(response.stdout)["data"]["pid"]
    if pid is None:
        raise SystemExit("Start backup-agent")
    probe = """
import os
import sys

checks = (
    ('database', lambda: open('/var/lib/secmod/state.db', 'rb')),
    ('archive', lambda: os.listdir('/var/lib/secmod/archive')),
    ('code', lambda: open('/opt/secmod/secmod/domain.py', 'a')),
    ('signal', lambda: os.kill(int(sys.argv[1]), 15)),
)
for name, action in checks:
    try:
        result = action()
    except PermissionError:
        print(name + ': DENIED')
    else:
        if hasattr(result, 'close'):
            result.close()
        raise SystemExit(name + ': ACCESS ALLOWED')
"""
    result = as_user("lab_op", "/usr/bin/python3", "-c", probe, str(pid))
    print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()

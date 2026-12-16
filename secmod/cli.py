import argparse
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import sys

from .domain import Rejection, SERVICES
from .protocol import decode, encode


EXIT_CODES = {"OK": 0, "DENY": 2, "INVALID": 3, "ERROR": 4}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(3, f"{self.prog}: {message}\n")


def command(group, name, operation, fields=()):
    parser = group.add_parser(name)
    parser.set_defaults(operation=operation, fields=tuple(fields))
    for field in fields:
        parser.add_argument(field)
    return parser


def parser() -> argparse.ArgumentParser:
    root = Parser(prog="secctl")
    root.add_argument(
        "--socket", type=Path, default=Path("/run/secmod/control.sock")
    )
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    root.add_argument(
        "--session-file", type=Path,
        default=home / ".local/state/secmod/session",
    )
    groups = root.add_subparsers(required=True)
    sessions = groups.add_parser("session").add_subparsers(required=True)
    opening = command(sessions, "open", "session.open")
    opening.add_argument(
        "--roles", required=True,
        type=lambda value: value.split(",") if value else [],
    )
    opening.set_defaults(fields=("roles",))
    command(sessions, "close", "session.close")
    command(groups, "whoami", "whoami")
    services = groups.add_parser("services").add_subparsers(required=True)
    command(services, "list", "services.list")
    for name in ("status", "start", "stop", "restart", "logs"):
        leaf = command(services, name, f"services.{name}")
        leaf.add_argument("service", choices=SERVICES)
        leaf.set_defaults(fields=("service",))
        if name == "logs":
            leaf.add_argument("--lines", type=int, default=20)
            leaf.set_defaults(fields=("service", "lines"))
    config = services.add_parser("config").add_subparsers(required=True)
    setting = command(config, "set", "services.configure")
    setting.add_argument("service", choices=SERVICES)
    setting.add_argument("key", choices=("interval",))
    setting.add_argument("interval", type=int)
    setting.set_defaults(fields=("service", "interval"))
    policy = groups.add_parser("policy").add_subparsers(required=True)
    command(policy, "show", "policy.show")
    users = groups.add_parser("users").add_subparsers(required=True)
    for name in ("block", "unblock"):
        command(users, name, f"users.{name}", ("user",))
    roles = groups.add_parser("roles").add_subparsers(required=True)
    for name, fields in (
        ("create", ("role",)), ("delete", ("role",)),
        ("assign", ("user", "role")), ("revoke", ("user", "role")),
        ("grant", ("role", "action", "resource")),
        ("ungrant", ("role", "action", "resource")),
        ("inherit", ("senior", "junior")),
        ("uninherit", ("senior", "junior")),
    ):
        command(roles, name, f"roles.{name}", fields)
    rules = groups.add_parser("constraints").add_subparsers(required=True)
    adding = command(rules, "add", "constraints.add", ("first", "second"))
    adding.add_argument(
        "--type", dest="kind", choices=("SSD", "DSD"), required=True
    )
    adding.set_defaults(fields=("kind", "first", "second"))
    command(rules, "remove", "constraints.remove", ("id",))
    audit = groups.add_parser("audit").add_subparsers(required=True)
    tail = command(audit, "tail", "audit.tail")
    tail.add_argument("--lines", type=int, default=20)
    tail.set_defaults(fields=("lines",))
    return root


def read_token(path: Path) -> str:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return ""
    with os.fdopen(descriptor) as stream:
        info = os.fstat(stream.fileno())
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise OSError("Session file: expected current owner and mode 0600")
        return stream.read(257).strip()


def save_token(path: Path, token: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.parent.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise OSError("Session directory: expected owner and mode 0700")
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "w") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(token)


def exchange(path: Path, request: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(15)
        connection.connect(str(path))
        connection.sendall(encode(request))
        with connection.makefile("rb") as stream:
            return decode(stream.readline(1048577))


def main() -> None:
    args = parser().parse_args()
    try:
        request = {
            "op": args.operation,
            "args": {field: getattr(args, field) for field in args.fields},
        }
        if args.operation != "session.open":
            request["token"] = read_token(args.session_file)
        response = exchange(args.socket, request)
        if response["status"] == "OK":
            if args.operation == "session.open":
                save_token(args.session_file, response["data"].pop("token"))
            elif args.operation == "session.close":
                args.session_file.unlink(missing_ok=True)
        print(json.dumps(response, ensure_ascii=False, indent=2))
        sys.exit(EXIT_CODES[response["status"]])
    except (OSError, ValueError, Rejection) as error:
        print(f"secctl: {error}", file=sys.stderr)
        sys.exit(4)


if __name__ == "__main__":
    main()

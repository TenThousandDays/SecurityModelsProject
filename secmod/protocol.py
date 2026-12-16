import json
import re
from dataclasses import dataclass

from .domain import PERMISSIONS, SERVICES, invalid


MAX_REQUEST = 65536
NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")


@dataclass(frozen=True)
class Command:
    op: str
    args: dict
    token: str = ""


SCHEMAS = {
    "session.open": {"roles": "roles"},
    "session.close": {},
    "whoami": {},
    "services.list": {},
    "services.status": {"service": "service"},
    "services.logs": {"service": "service", "lines": "lines"},
    "services.start": {"service": "service"},
    "services.stop": {"service": "service"},
    "services.restart": {"service": "service"},
    "services.configure": {"service": "service", "interval": "interval"},
    "policy.show": {},
    "users.block": {"user": "name"},
    "users.unblock": {"user": "name"},
    "roles.create": {"role": "name"},
    "roles.delete": {"role": "name"},
    "roles.assign": {"user": "name", "role": "name"},
    "roles.revoke": {"user": "name", "role": "name"},
    "roles.grant": {"role": "name", "action": "text", "resource": "text"},
    "roles.ungrant": {"role": "name", "action": "text", "resource": "text"},
    "roles.inherit": {"senior": "name", "junior": "name"},
    "roles.uninherit": {"senior": "name", "junior": "name"},
    "constraints.add": {"kind": "kind", "first": "name", "second": "name"},
    "constraints.remove": {"id": "text"},
    "audit.tail": {"lines": "lines"},
}


def valid_value(value, kind: str) -> bool:
    if kind in {"lines", "interval"}:
        maximum = 100 if kind == "lines" else 3600
        return type(value) is int and 1 <= value <= maximum
    if kind == "roles":
        return (
            isinstance(value, list)
            and all(valid_value(role, "name") for role in value)
            and len(set(value)) == len(value)
        )
    if not isinstance(value, str) or len(value) > 256:
        return False
    if kind == "name":
        return bool(NAME.fullmatch(value))
    if kind == "service":
        return value in SERVICES
    if kind == "kind":
        return value in {"SSD", "DSD"}
    return bool(value)


def parse_request(request: dict) -> Command:
    if not isinstance(request, dict) or set(request) - {"op", "args", "token"}:
        invalid("INVALID_REQUEST")
    op = request.get("op")
    if not isinstance(op, str) or op not in SCHEMAS:
        invalid("UNKNOWN_OPERATION")
    args = request.get("args", {})
    schema = SCHEMAS[op]
    if not isinstance(args, dict) or set(args) != set(schema):
        invalid("INVALID_ARGUMENTS")
    if any(not valid_value(args[name], kind) for name, kind in schema.items()):
        invalid("INVALID_ARGUMENTS")
    token = request.get("token", "")
    if not isinstance(token, str) or len(token) > 256:
        invalid("INVALID_TOKEN")
    if op == "session.open" and token:
        invalid("UNEXPECTED_TOKEN")
    if op in {"roles.grant", "roles.ungrant"}:
        if (args["action"], args["resource"]) not in PERMISSIONS:
            invalid("INVALID_PERMISSION")
    return Command(op, args, token)


def required_permission(command: Command) -> tuple[str, str] | None:
    op = command.op
    if op.startswith("services.") and op != "services.list":
        return op.split(".")[1], command.args["service"]
    if op in {"session.open", "session.close", "whoami", "services.list"}:
        return None
    if op == "audit.tail":
        return "audit.read", "audit"
    if op == "policy.show":
        return "policy.read", "policy"
    return "policy.write", "policy"


def encode(message: dict) -> bytes:
    return (json.dumps(message, ensure_ascii=False) + "\n").encode()


def decode(data: bytes) -> dict:
    try:
        return json.loads(data)
    except (ValueError, UnicodeError):
        invalid("INVALID_JSON")

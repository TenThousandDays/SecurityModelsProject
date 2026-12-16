from dataclasses import replace

from .domain import Policy, constraint_id, invalid
from .protocol import Command


def user_uid(policy: Policy, name: str) -> int:
    for uid, user in policy.users.items():
        if user.name == name:
            return uid
    invalid("USER_NOT_FOUND")


def require_role(policy: Policy, role: str) -> None:
    if role not in policy.roles:
        invalid("ROLE_NOT_FOUND")


def update_relation(relation: set, value: tuple, remove: bool) -> None:
    if remove:
        if value not in relation:
            invalid("NOT_FOUND")
        relation.remove(value)
    else:
        if value in relation:
            invalid("ALREADY_EXISTS")
        relation.add(value)


def change_policy(policy: Policy, command: Command) -> None:
    op, args = command.op, command.args
    match op:
        case "users.block" | "users.unblock":
            uid = user_uid(policy, args["user"])
            policy.users[uid] = replace(
                policy.users[uid], enabled=op == "users.unblock"
            )
        case "roles.create":
            if args["role"] in policy.roles:
                invalid("ALREADY_EXISTS")
            policy.roles[args["role"]] = set()
        case "roles.delete":
            role = args["role"]
            require_role(policy, role)
            used = (
                policy.roles[role]
                or any(r == role for _, r in policy.assignments)
                or any(role in edge for edge in policy.hierarchy)
                or any(role in pair for pair in policy.ssd | policy.dsd)
            )
            if used:
                invalid("ROLE_IN_USE")
            del policy.roles[role]
        case "roles.assign" | "roles.revoke":
            require_role(policy, args["role"])
            pair = (user_uid(policy, args["user"]), args["role"])
            update_relation(policy.assignments, pair, op == "roles.revoke")
        case "roles.grant" | "roles.ungrant":
            require_role(policy, args["role"])
            update_relation(
                policy.roles[args["role"]],
                (args["action"], args["resource"]), op == "roles.ungrant",
            )
        case "roles.inherit" | "roles.uninherit":
            for name in ("senior", "junior"):
                require_role(policy, args[name])
            update_relation(
                policy.hierarchy, (args["senior"], args["junior"]),
                op == "roles.uninherit",
            )
        case "constraints.add":
            for name in ("first", "second"):
                require_role(policy, args[name])
            pair = tuple(sorted((args["first"], args["second"])))
            pairs = policy.ssd if args["kind"] == "SSD" else policy.dsd
            update_relation(pairs, pair, False)
        case "constraints.remove":
            for kind, pairs in (("SSD", policy.ssd), ("DSD", policy.dsd)):
                for pair in list(pairs):
                    if constraint_id(kind, pair) == args["id"]:
                        pairs.remove(pair)
                        return
            invalid("CONSTRAINT_NOT_FOUND")
        case _:
            invalid("UNKNOWN_OPERATION")

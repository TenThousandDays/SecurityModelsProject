import argparse
import os
from pathlib import Path
import pwd

from .domain import Policy, SERVICES, State, User
from .rbac import validate_policy
from .storage import Storage


INITIAL_ROLES = {
    "lab_view": ("viewer",),
    "lab_op": ("operator",),
    "lab_eng": ("senior_operator",),
    "lab_audit": ("auditor",),
    "lab_admin": ("policy_admin",),
    "lab_dual": ("operator", "auditor"),
}


def initial_state(users: dict[str, int]) -> State:
    if set(users) != set(INITIAL_ROLES):
        raise ValueError("Expected the six laboratory users")
    if len(set(users.values())) != len(users):
        raise ValueError("Laboratory users must have different UIDs")
    policy = Policy(
        users={uid: User(uid, name) for name, uid in users.items()},
        roles={
            "viewer": {
                (action, service)
                for action in ("status", "logs")
                for service in SERVICES
            },
            "operator": {
                (action, SERVICES[0])
                for action in ("start", "stop", "restart")
            },
            "senior_operator": {
                (action, SERVICES[1])
                for action in ("start", "stop", "restart")
            } | {("configure", service) for service in SERVICES},
            "auditor": {("policy.read", "policy"), ("audit.read", "audit")},
            "policy_admin": {
                ("policy.read", "policy"), ("policy.write", "policy")
            },
        },
        assignments={
            (users[name], role)
            for name, roles in INITIAL_ROLES.items()
            for role in roles
        },
        hierarchy={
            ("senior_operator", "operator"), ("operator", "viewer")
        },
        ssd={("operator", "policy_admin")},
        dsd={("auditor", "operator")},
    )
    validate_policy(policy)
    return State(policy)


def initialize(data_dir: Path, users: dict[str, int]) -> None:
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in ("archive", "logs"):
        (data_dir / name).mkdir(mode=0o700, exist_ok=True)
    storage = Storage(data_dir / "state.db")
    try:
        if not storage.initialized():
            storage.save(initial_state(users))
    finally:
        storage.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    initialize(
        args.data_dir,
        {name: pwd.getpwnam(name).pw_uid for name in INITIAL_ROLES},
    )


if __name__ == "__main__":
    main()

from dataclasses import dataclass, field


SERVICES = ("backup-agent", "integrity-checker")
SERVICE_ACTIONS = {"status", "logs", "start", "stop", "restart", "configure"}
OPERATOR_ACTIONS = {"start", "stop", "restart", "configure"}
PERMISSIONS = {
    (action, service)
    for service in SERVICES
    for action in SERVICE_ACTIONS
} | {
    ("policy.read", "policy"),
    ("policy.write", "policy"),
    ("audit.read", "audit"),
}
POLICY_WRITE = ("policy.write", "policy")
Permission = tuple[str, str]
RolePair = tuple[str, str]


class Rejection(Exception):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def invalid(reason: str) -> None:
    raise Rejection("INVALID", reason)


def deny(reason: str) -> None:
    raise Rejection("DENY", reason)


@dataclass(frozen=True)
class User:
    uid: int
    name: str
    enabled: bool = True


@dataclass(frozen=True)
class Session:
    uid: int
    roles: frozenset[str]


@dataclass
class Policy:
    users: dict[int, User] = field(default_factory=dict)
    roles: dict[str, set[Permission]] = field(default_factory=dict)
    assignments: set[tuple[int, str]] = field(default_factory=set)
    hierarchy: set[RolePair] = field(default_factory=set)
    ssd: set[RolePair] = field(default_factory=set)
    dsd: set[RolePair] = field(default_factory=set)
    version: int = 1


@dataclass
class State:
    policy: Policy
    sessions: dict[str, Session] = field(default_factory=dict)
    processes: dict[str, str] = field(
        default_factory=lambda: dict.fromkeys(SERVICES, "stopped")
    )
    intervals: dict[str, int] = field(
        default_factory=lambda: dict(zip(SERVICES, (5, 10)))
    )


def constraint_id(kind: str, pair: RolePair) -> str:
    return ":".join((kind, *pair))


def constraints(policy: Policy) -> list[dict]:
    return [
        {"id": constraint_id(kind, pair), "kind": kind, "roles": list(pair)}
        for kind, pairs in (("SSD", policy.ssd), ("DSD", policy.dsd))
        for pair in sorted(pairs)
    ]


def policy_view(policy: Policy) -> dict:
    return {
        "version": policy.version,
        "users": [vars(policy.users[uid]) for uid in sorted(policy.users)],
        "roles": {
            role: [list(p) for p in sorted(permissions)]
            for role, permissions in sorted(policy.roles.items())
        },
        "assignments": [list(a) for a in sorted(policy.assignments)],
        "hierarchy": [list(edge) for edge in sorted(policy.hierarchy)],
        "constraints": constraints(policy),
    }


def state_view(state: State) -> dict:
    return {
        "policy": policy_view(state.policy),
        "sessions": {
            key: {"uid": session.uid, "roles": sorted(session.roles)}
            for key, session in sorted(state.sessions.items())
        },
        "processes": dict(state.processes),
        "intervals": dict(state.intervals),
    }

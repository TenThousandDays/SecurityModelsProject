import argparse
from collections import deque
from copy import deepcopy
import json

from .domain import Policy, Session, State, User, state_view
from .model import ReferenceModel
from .rbac import session_valid, validate_policy


def reduced_state() -> State:
    policy = Policy(
        users={1: User(1, "admin"), 2: User(2, "worker")},
        roles={
            "admin": {("policy.write", "policy")},
            "reader": {("status", "backup-agent")},
            "runner": {("stop", "backup-agent")},
        },
        assignments={(1, "admin"), (2, "reader")},
        ssd={("admin", "runner")}, dsd={("admin", "runner")},
    )
    return State(policy, sessions={
        "admin": Session(1, frozenset({"admin"})),
        "worker": Session(2, frozenset({"reader"})),
    })


def transitions():
    admin = [
        ("roles.assign", {"user": "worker", "role": "runner"}),
        ("roles.assign", {"user": "worker", "role": "admin"}),
        ("roles.revoke", {"user": "worker", "role": "reader"}),
        ("roles.inherit", {"senior": "reader", "junior": "runner"}),
        ("roles.inherit", {"senior": "runner", "junior": "reader"}),
        ("roles.grant", {"role": "reader", "action": "start",
                         "resource": "backup-agent"}),
        ("roles.ungrant", {"role": "admin", "action": "policy.write",
                           "resource": "policy"}),
        ("constraints.add", {"kind": "DSD", "first": "reader",
                             "second": "runner"}),
    ]
    result = [(1, {"op": op, "args": args, "token": "admin"})
              for op, args in admin]
    result.extend(
        (2, {"op": "services." + action, "token": "worker",
             "args": {"service": "backup-agent"}})
        for action in ("start", "stop", "status")
    )
    result.extend(
        (2, {"op": "session.open", "args": {"roles": roles}})
        for roles in (["runner"], ["reader", "runner"])
    )
    return result


def explore(depth: int = 4) -> dict:
    initial = reduced_state()
    queue = deque([(initial, 0)])
    visited = {json.dumps(state_view(initial), sort_keys=True)}
    checked = 0
    alphabet = transitions()
    while queue:
        state, level = queue.popleft()
        validate_policy(state.policy)
        assert all(
            session_valid(state.policy, s) for s in state.sessions.values()
        )
        if level == depth:
            continue
        for uid, request in alphabet:
            model = ReferenceModel(state)
            before = state_view(state)
            response = model.step(
                request, uid, issued_token=f"session-{level}"
            )
            checked += 1
            if response["status"] in {"DENY", "INVALID"}:
                assert state_view(model.state) == before
            model.check_invariants()
            successor = json.dumps(state_view(model.state), sort_keys=True)
            if successor not in visited:
                visited.add(successor)
                queue.append((deepcopy(model.state), level + 1))
    return {"depth": depth, "states": len(visited), "transitions": checked}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--depth", type=int, choices=range(1, 7), default=4)
    args = parser.parse_args()
    print(json.dumps(explore(args.depth), indent=2))


if __name__ == "__main__":
    main()

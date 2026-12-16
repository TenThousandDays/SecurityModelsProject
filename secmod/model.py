from copy import deepcopy
from dataclasses import replace

from .domain import (
    OPERATOR_ACTIONS, PERMISSIONS, POLICY_WRITE, Rejection, Session, State,
    constraint_id, deny, invalid, policy_view,
)
from .protocol import parse_request, required_permission


class ReferenceModel:
    def __init__(self, state: State):
        self.state = deepcopy(state)
        self.check_invariants()

    @staticmethod
    def reachability(policy):
        reachable = {role: {role} for role in policy.roles}
        for _ in policy.roles:
            for senior, junior in policy.hierarchy:
                reachable[senior] |= reachable[junior]
        return reachable

    @classmethod
    def expand(cls, policy, roles):
        reachable = cls.reachability(policy)
        return set().union(*(reachable[role] for role in roles))

    @classmethod
    def authorized(cls, policy, uid):
        return cls.expand(
            policy,
            {role for owner, role in policy.assignments if owner == uid},
        )

    @classmethod
    def grants(cls, policy, roles):
        return set().union(*(
            policy.roles[role] for role in cls.expand(policy, roles)
        ))

    @classmethod
    def admissible(cls, policy, session):
        user = policy.users.get(session.uid)
        if not user or not user.enabled:
            return False
        if not session.roles <= cls.authorized(policy, session.uid):
            return False
        effective = cls.expand(policy, session.roles)
        return not any({a, b} <= effective for a, b in policy.dsd)

    @classmethod
    def validate(cls, policy):
        if any(uid != user.uid for uid, user in policy.users.items()):
            invalid("INVALID_USER")
        if len({u.name for u in policy.users.values()}) != len(policy.users):
            invalid("DUPLICATE_USER")
        if any(
            p not in PERMISSIONS
            for values in policy.roles.values() for p in values
        ):
            invalid("INVALID_PERMISSION")
        for uid, role in policy.assignments:
            if uid not in policy.users or role not in policy.roles:
                invalid("INVALID_ASSIGNMENT")
        for pair in policy.hierarchy | policy.ssd | policy.dsd:
            if len(pair) != 2 or pair[0] == pair[1]:
                invalid("INVALID_ROLE_REFERENCE")
            if any(role not in policy.roles for role in pair):
                invalid("INVALID_ROLE_REFERENCE")
        reachable = cls.reachability(policy)
        if any(a in reachable[b] for a, b in policy.hierarchy):
            invalid("HIERARCHY_CYCLE")
        administrators = []
        for uid, user in policy.users.items():
            available = cls.authorized(policy, uid)
            if any({a, b} <= available for a, b in policy.ssd):
                invalid("SSD_CONFLICT")
            grants = cls.grants(policy, available)
            if POLICY_WRITE in grants and any(
                action in OPERATOR_ACTIONS for action, _ in grants
            ):
                invalid("ADMIN_OPERATOR_CONFLICT")
            administrators.extend(
                (uid, role) for role in available
                if user.enabled and POLICY_WRITE in cls.grants(policy, {role})
                and cls.admissible(policy, Session(uid, frozenset({role})))
            )
        if not administrators:
            invalid("LAST_ADMIN")

    def check_invariants(self):
        self.validate(self.state.policy)
        assert all(
            self.admissible(self.state.policy, session)
            for session in self.state.sessions.values()
        )
        assert all(type(n) is int and 1 <= n <= 3600
                   for n in self.state.intervals.values())
        assert all(value in {"running", "stopped", "failed"}
                   for value in self.state.processes.values())

    def step(self, request, uid, issued_token=None, execution_event=None):
        candidate = deepcopy(self.state)
        try:
            command = parse_request(request)
            policy = candidate.policy
            user = policy.users.get(uid)
            if not user:
                deny("USER_NOT_REGISTERED")
            if not user.enabled:
                deny("USER_DISABLED")
            session = None
            if command.op == "session.open":
                roles = set(command.args["roles"])
                if not roles <= self.authorized(policy, uid):
                    deny("ROLE_NOT_ASSIGNED")
                if any(
                    set(pair) <= self.expand(policy, roles)
                    for pair in policy.dsd
                ):
                    deny("DSD_CONFLICT")
            else:
                session = candidate.sessions.get(command.token)
                if session is None:
                    deny("SESSION_NOT_FOUND")
                if session.uid != uid:
                    deny("SESSION_OWNER_MISMATCH")
                if not self.admissible(policy, session):
                    deny("SESSION_INVALID")
            permission = required_permission(command)
            if (
                permission
                and permission not in self.grants(policy, session.roles)
            ):
                deny("NO_PERMISSION")
            if execution_event is not None and command.op in {
                "services.start", "services.stop", "services.restart"
            }:
                if execution_event not in {"running", "stopped", "failed"}:
                    invalid("INVALID_EXECUTION_EVENT")
                candidate.processes[command.args["service"]] = execution_event
                self.state = candidate
                self.check_invariants()
                return self.response("ERROR", "EXECUTION_ERROR")
            if issued_token is None:
                index = 0
                while f"model-{index}" in candidate.sessions:
                    index += 1
                issued_token = f"model-{index}"
            data = self.transition(candidate, command, uid, issued_token)
            self.state = candidate
            self.check_invariants()
            return self.response("OK", "OK", data)
        except Rejection as error:
            return self.response(error.status, error.reason)

    def response(self, status, reason, data=None):
        return {
            "status": status, "reason": reason,
            "policy_version": self.state.policy.version, "data": data,
        }

    def transition(self, state, command, uid, token):
        op, args, policy = command.op, command.args, state.policy
        if op == "session.open":
            state.sessions[token] = Session(
                uid, frozenset(args["roles"])
            )
            return {"token": token, "roles": sorted(args["roles"])}
        if op == "session.close":
            del state.sessions[command.token]
            return None
        if op.startswith("services."):
            service = args.get("service")
            action = op.split(".")[1]
            if action in {"start", "restart"}:
                state.processes[service] = "running"
            elif action == "stop":
                state.processes[service] = "stopped"
            elif action == "configure":
                state.intervals[service] = args["interval"]
            return None
        if op in {"whoami", "policy.show", "audit.tail"}:
            return policy_view(policy) if op == "policy.show" else None
        self.mutate(policy, command)
        self.validate(policy)
        state.sessions = {
            key: session for key, session in state.sessions.items()
            if self.admissible(policy, session)
        }
        policy.version += 1
        return None

    @staticmethod
    def find_user(policy, name):
        matches = [
            uid for uid, user in policy.users.items() if user.name == name
        ]
        if not matches:
            invalid("USER_NOT_FOUND")
        return matches[0]

    @staticmethod
    def edit(values, value, remove):
        if remove and value not in values:
            invalid("NOT_FOUND")
        if not remove and value in values:
            invalid("ALREADY_EXISTS")
        if remove:
            values.discard(value)
        else:
            values.add(value)

    def mutate(self, policy, command):
        op, args = command.op, command.args
        for key in ("role", "senior", "junior", "first", "second"):
            if (
                key in args and op != "roles.create"
                and args[key] not in policy.roles
            ):
                invalid("ROLE_NOT_FOUND")
        if op in {"users.block", "users.unblock"}:
            uid = self.find_user(policy, args["user"])
            policy.users[uid] = replace(
                policy.users[uid], enabled=op.endswith("unblock")
            )
        elif op == "roles.create":
            if args["role"] in policy.roles:
                invalid("ALREADY_EXISTS")
            policy.roles[args["role"]] = set()
        elif op == "roles.delete":
            role = args["role"]
            references = (
                policy.roles[role]
                or any(r == role for _, r in policy.assignments)
                or any(
                    role in pair
                    for pair in policy.hierarchy | policy.ssd | policy.dsd
                )
            )
            if references:
                invalid("ROLE_IN_USE")
            policy.roles.pop(role)
        elif op in {"roles.assign", "roles.revoke"}:
            pair = (self.find_user(policy, args["user"]), args["role"])
            self.edit(policy.assignments, pair, op.endswith("revoke"))
        elif op in {"roles.grant", "roles.ungrant"}:
            self.edit(
                policy.roles[args["role"]],
                (args["action"], args["resource"]), op.endswith("ungrant"),
            )
        elif op in {"roles.inherit", "roles.uninherit"}:
            self.edit(
                policy.hierarchy, (args["senior"], args["junior"]),
                op.endswith("uninherit"),
            )
        elif op == "constraints.add":
            pair = tuple(sorted((args["first"], args["second"])))
            pairs = policy.ssd if args["kind"] == "SSD" else policy.dsd
            self.edit(pairs, pair, False)
        elif op == "constraints.remove":
            for kind, pairs in (("SSD", policy.ssd), ("DSD", policy.dsd)):
                matches = [
                    pair for pair in pairs
                    if constraint_id(kind, pair) == args["id"]
                ]
                if matches:
                    pairs.remove(matches[0])
                    return
            invalid("CONSTRAINT_NOT_FOUND")

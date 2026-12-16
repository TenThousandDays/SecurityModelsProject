from copy import deepcopy
import os
import secrets
import sqlite3

from . import rbac
from .administration import change_policy
from .domain import Rejection, Session, deny, policy_view
from .protocol import parse_request, required_permission


class Application:
    def __init__(self, storage, supervisor):
        self.storage = storage
        self.supervisor = supervisor
        self.state = storage.load()
        rbac.validate_policy(self.state.policy)

    def response(self, status, reason, data=None):
        return {
            "status": status, "reason": reason,
            "policy_version": self.state.policy.version, "data": data,
        }

    def handle(self, request, uid: int) -> dict:
        command = None
        session = None
        audit_id = None
        resource = ""
        try:
            command = parse_request(request)
            permission = required_permission(command)
            resource = command.args.get(
                "service", permission[1] if permission else ""
            )
            session = self.authenticate(command, uid)
            if permission:
                rbac.authorize(self.state.policy, session, permission)
            audit_id = self.storage.begin_audit(
                uid, sorted(session.roles) if session else [], command.op,
                resource,
                self.state.policy.version,
            )
            candidate = deepcopy(self.state)
            data = self.execute(candidate, command, uid, session)
            if (
                candidate.policy != self.state.policy
                or candidate.intervals != self.state.intervals
            ):
                self.storage.save(candidate, audit_id)
            else:
                self.storage.finish_audit(audit_id, "OK")
            self.state = candidate
            return self.response("OK", "OK", data)
        except Rejection as error:
            try:
                if audit_id is None:
                    op = command.op if command else "invalid.request"
                    audit_id = self.storage.begin_audit(
                        uid, sorted(session.roles) if session else [],
                        op, resource,
                        self.state.policy.version, error.status, error.reason,
                    )
                self.storage.finish_audit(
                    audit_id, error.status, error.status, error.reason
                )
            except sqlite3.Error:
                return self.response("ERROR", "STORAGE_ERROR")
            return self.response(error.status, error.reason)
        except (OSError, sqlite3.Error) as error:
            self.state.processes = dict(self.supervisor.states)
            reason = (
                "STORAGE_ERROR" if isinstance(error, sqlite3.Error)
                else "EXECUTION_ERROR"
            )
            if audit_id is not None:
                try:
                    self.storage.finish_audit(
                        audit_id, "ERROR", reason=reason
                    )
                except sqlite3.Error:
                    pass
            return self.response("ERROR", reason)

    def authenticate(self, command, uid: int):
        user = self.state.policy.users.get(uid)
        if user is None:
            deny("USER_NOT_REGISTERED")
        if not user.enabled:
            deny("USER_DISABLED")
        if command.op == "session.open":
            rbac.check_activation(
                self.state.policy, uid, set(command.args["roles"])
            )
            return None
        session = self.state.sessions.get(command.token)
        if session is None:
            deny("SESSION_NOT_FOUND")
        if session.uid != uid:
            deny("SESSION_OWNER_MISMATCH")
        if not rbac.session_valid(self.state.policy, session):
            deny("SESSION_INVALID")
        return session

    def execute(self, state, command, uid, session):
        op, args = command.op, command.args
        policy = state.policy
        if op == "session.open":
            token = secrets.token_urlsafe(32)
            state.sessions[token] = Session(
                uid, frozenset(args["roles"])
            )
            return {"token": token, "roles": sorted(args["roles"])}
        if op == "session.close":
            del state.sessions[command.token]
            return None
        if op == "whoami":
            return {
                "uid": uid, "user": policy.users[uid].name,
                "authorized_roles": sorted(rbac.authorized_roles(policy, uid)),
                "active_roles": sorted(session.roles),
                "effective_roles": sorted(
                    rbac.inherited_roles(policy, set(session.roles))
                ),
            }
        if op == "services.list":
            grants = rbac.permissions(policy, set(session.roles))
            return [
                self.service_status(state, service)
                for service in state.processes
                if ("status", service) in grants
            ]
        if op.startswith("services."):
            return self.service_command(state, command)
        if op == "audit.tail":
            return self.storage.audit_tail(args["lines"])
        if op == "policy.show":
            return policy_view(policy)
        change_policy(policy, command)
        rbac.validate_policy(policy)
        state.sessions = {
            key: value for key, value in state.sessions.items()
            if rbac.session_valid(policy, value)
        }
        policy.version += 1
        return None

    def service_command(self, state, command):
        action = command.op.split(".")[1]
        service = command.args["service"]
        if action == "logs":
            return self.supervisor.logs(service, command.args["lines"])
        if action == "configure":
            state.intervals[service] = command.args["interval"]
        elif action != "status":
            self.supervisor.perform(action, service)
            state.processes = dict(self.supervisor.states)
        return self.service_status(state, service)

    def service_status(self, state, service):
        return {
            "service": service, "state": state.processes[service],
            "pid": self.supervisor.pid(service),
            "interval": state.intervals[service],
        }

    def refresh(self) -> None:
        for service in self.supervisor.poll():
            self.state.processes[service] = self.supervisor.states[service]
            audit_id = self.storage.begin_audit(
                os.getuid(), [], "process.exit", service,
                self.state.policy.version,
            )
            self.storage.finish_audit(audit_id, "ERROR", reason="PROCESS_EXIT")

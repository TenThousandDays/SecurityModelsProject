from pathlib import Path
import tempfile
import time
import unittest

from secmod.application import Application
from secmod.domain import SERVICES, state_view
from secmod.model import ReferenceModel
from secmod.seed import INITIAL_ROLES, initial_state, initialize
from secmod.storage import Storage


USERS = dict(zip(INITIAL_ROLES, range(11001, 11007)))


def wait_for(condition, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = condition()
        if result:
            return result
        time.sleep(0.02)
    raise AssertionError("Timed out waiting for the stand")


class MemorySupervisor:
    def __init__(self):
        self.states = dict.fromkeys(SERVICES, "stopped")
        self.calls = []

    def perform(self, action, service):
        self.calls.append((action, service))
        self.states[service] = "stopped" if action == "stop" else "running"

    def pid(self, service):
        return 12345 if self.states[service] == "running" else None

    def logs(self, service, lines):
        return []

    def poll(self):
        return []


class ApplicationCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.users = USERS.copy()
        self.data = self.directory / "data"
        initialize(self.data, self.users)
        self.storage = Storage(self.data / "state.db")
        self.addCleanup(self.storage.close)
        self.supervisor = MemorySupervisor()
        self.app = Application(self.storage, self.supervisor)
        self.model = ReferenceModel(initial_state(self.users))
        self.tokens = {}

    def request(self, user, op, args=None, token=None):
        request = {"op": op, "args": args or {}}
        if op != "session.open":
            request["token"] = (
                token if token is not None else self.tokens.get(user, "")
            )
        return request

    def call(self, user, op, args=None, token=None):
        request = self.request(user, op, args, token)
        actual = self.app.handle(request, self.users[user])
        issued = actual["data"]["token"] if (
            op == "session.open" and actual["status"] == "OK"
        ) else "unused"
        expected = self.model.step(
            request, self.users[user], issued_token=issued
        )
        for key in ("status", "reason", "policy_version"):
            self.assertEqual(
                actual[key], expected[key], (op, actual, expected)
            )
        self.assertEqual(
            state_view(self.app.state), state_view(self.model.state)
        )
        if issued != "unused":
            self.tokens[user] = issued
        return actual

    def open(self, user, *roles):
        result = self.call(user, "session.open", {"roles": list(roles)})
        self.assertEqual(result["status"], "OK", result)
        return result["data"]["token"]

    def admin(self, op, args):
        if "lab_admin" not in self.tokens:
            self.open("lab_admin", "policy_admin")
        return self.call("lab_admin", op, args)

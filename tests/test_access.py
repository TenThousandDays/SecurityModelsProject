from copy import deepcopy
import json
import random
import sqlite3
from unittest.mock import patch

from secmod.domain import SERVICES, state_view
from secmod.storage import Storage

from .support import ApplicationCase


class AccessTests(ApplicationCase):
    def test_resource_permissions_and_inheritance(self):
        self.open("lab_view", "viewer")
        self.open("lab_op", "operator")
        self.open("lab_eng", "senior_operator")
        for service in SERVICES:
            self.assertEqual(self.call(
                "lab_view", "services.status", {"service": service}
            )["status"], "OK")
            self.assertEqual(self.call(
                "lab_view", "services.stop", {"service": service}
            )["reason"], "NO_PERMISSION")
            self.assertEqual(self.call(
                "lab_eng", "services.restart", {"service": service}
            )["status"], "OK")
        self.assertEqual(self.call(
            "lab_op", "services.stop", {"service": SERVICES[1]}
        )["status"], "DENY")
        self.assertEqual(self.call(
            "lab_op", "services.stop", {"service": SERVICES[0]}
        )["status"], "OK")

    def test_only_active_roles_provide_permissions(self):
        self.open("lab_eng", "viewer")
        self.assertEqual(self.call(
            "lab_eng", "services.start", {"service": SERVICES[0]}
        )["reason"], "NO_PERMISSION")
        self.assertEqual(self.call(
            "lab_view", "session.open", {"roles": ["operator"]}
        )["reason"], "ROLE_NOT_ASSIGNED")

    def test_static_conflict_and_rollback(self):
        before = deepcopy(self.app.state.policy)
        result = self.admin("roles.assign", {
            "user": "lab_op", "role": "policy_admin",
        })
        self.assertEqual(result["reason"], "SSD_CONFLICT")
        self.assertEqual(self.app.state.policy, before)
        self.assertEqual(self.storage.load().policy, before)

    def test_permission_alias_does_not_bypass_separation(self):
        self.admin("roles.create", {"role": "alias"})
        grants = (("policy.write", "policy"), ("stop", SERVICES[1]))
        for action, resource in grants:
            self.admin("roles.grant", {
                "role": "alias", "action": action, "resource": resource,
            })
        result = self.admin(
            "roles.assign", {"user": "lab_view", "role": "alias"}
        )
        self.assertEqual(result["reason"], "ADMIN_OPERATOR_CONFLICT")

    def test_dynamic_conflict_with_inherited_roles(self):
        result = self.call("lab_dual", "session.open", {
            "roles": ["operator", "auditor"],
        })
        self.assertEqual(result["reason"], "DSD_CONFLICT")
        self.open("lab_dual", "operator")
        self.open("lab_dual", "auditor")
        self.admin("roles.assign", {"user": "lab_eng", "role": "auditor"})
        result = self.call("lab_eng", "session.open", {
            "roles": ["senior_operator", "auditor"],
        })
        self.assertEqual(result["reason"], "DSD_CONFLICT")

    def test_cycle_and_last_administrator_are_rejected(self):
        result = self.admin("roles.inherit", {
            "senior": "viewer", "junior": "senior_operator",
        })
        self.assertEqual(result["reason"], "HIERARCHY_CYCLE")
        for op, args in (
            ("users.block", {"user": "lab_admin"}),
            ("roles.revoke", {"user": "lab_admin", "role": "policy_admin"}),
            ("roles.ungrant", {
                "role": "policy_admin", "action": "policy.write",
                "resource": "policy",
            }),
        ):
            self.assertEqual(self.admin(op, args)["reason"], "LAST_ADMIN")

    def test_revocation_and_blocking_apply_to_open_sessions(self):
        self.open("lab_op", "operator")
        self.admin("roles.ungrant", {
            "role": "operator", "action": "stop", "resource": SERVICES[0],
        })
        self.assertEqual(self.call(
            "lab_op", "services.stop", {"service": SERVICES[0]}
        )["reason"], "NO_PERMISSION")
        self.admin("roles.revoke", {"user": "lab_op", "role": "operator"})
        result = self.call("lab_op", "whoami")
        self.assertEqual(result["reason"], "SESSION_NOT_FOUND")
        self.open("lab_view", "viewer")
        self.admin("users.block", {"user": "lab_view"})
        result = self.call("lab_view", "whoami")
        self.assertEqual(result["reason"], "USER_DISABLED")
        self.admin("users.unblock", {"user": "lab_view"})
        result = self.call("lab_view", "whoami")
        self.assertEqual(result["reason"], "SESSION_NOT_FOUND")

    def test_new_dynamic_constraint_closes_invalid_sessions(self):
        self.open("lab_dual", "auditor", "viewer")
        self.admin("constraints.add", {
            "kind": "DSD", "first": "auditor", "second": "viewer",
        })
        result = self.call("lab_dual", "whoami")
        self.assertEqual(result["reason"], "SESSION_NOT_FOUND")
        self.admin("constraints.remove", {"id": "DSD:auditor:viewer"})
        self.open("lab_dual", "auditor", "viewer")

    def test_session_is_bound_to_uid_and_admin_has_no_service_access(self):
        token = self.open("lab_op", "operator")
        result = self.call("lab_view", "whoami", token=token)
        self.assertEqual(result["reason"], "SESSION_OWNER_MISMATCH")
        self.open("lab_admin", "policy_admin")
        self.assertEqual(self.call(
            "lab_admin", "services.start", {"service": SERVICES[0]}
        )["reason"], "NO_PERMISSION")

    def test_role_lifecycle(self):
        self.admin("roles.create", {"role": "custom"})
        self.admin("roles.inherit", {"senior": "custom", "junior": "viewer"})
        self.admin("roles.assign", {"user": "lab_view", "role": "custom"})
        self.assertEqual(self.admin(
            "roles.delete", {"role": "custom"}
        )["reason"], "ROLE_IN_USE")
        self.admin("roles.revoke", {"user": "lab_view", "role": "custom"})
        self.admin("roles.uninherit", {"senior": "custom", "junior": "viewer"})
        result = self.admin("roles.delete", {"role": "custom"})
        self.assertEqual(result["status"], "OK")

    def test_strict_requests_and_configuration_bounds(self):
        self.open("lab_eng", "senior_operator")
        before = state_view(self.app.state)
        for value in (0, 3601, True, "5", 1.5):
            result = self.call("lab_eng", "services.configure", {
                "service": SERVICES[0], "interval": value,
            })
            self.assertEqual(result["status"], "INVALID")
            self.assertEqual(state_view(self.app.state), before)
        for value in (1, 3600):
            self.assertEqual(self.call("lab_eng", "services.configure", {
                "service": SERVICES[0], "interval": value,
            })["status"], "OK")
        malformed = self.request("lab_eng", "whoami")
        malformed["uid"] = self.users["lab_admin"]
        result = self.app.handle(malformed, self.users["lab_eng"])
        self.assertEqual(result["status"], "INVALID")

    def test_audit_failure_prevents_process_action(self):
        self.open("lab_op", "operator")
        request = self.request(
            "lab_op", "services.start", {"service": SERVICES[0]}
        )
        with patch.object(
            self.storage, "begin_audit", side_effect=sqlite3.OperationalError
        ):
            result = self.app.handle(request, self.users["lab_op"])
        self.assertEqual(result["reason"], "STORAGE_ERROR")
        self.assertEqual(self.supervisor.calls, [])

    def test_denied_action_records_the_requested_resource(self):
        self.open("lab_op", "operator")
        self.call("lab_op", "services.stop", {"service": SERVICES[1]})
        record = self.storage.audit_tail(1)[0]
        self.assertEqual(record["decision"], "DENY")
        self.assertEqual(record["resource"], SERVICES[1])

    def test_process_failure_matches_model_without_changing_permissions(self):
        self.open("lab_op", "operator")
        request = self.request(
            "lab_op", "services.start", {"service": SERVICES[0]}
        )

        def fail_start(*_):
            self.supervisor.states[SERVICES[0]] = "failed"
            raise OSError("Cannot start worker")

        with patch.object(self.supervisor, "perform", side_effect=fail_start):
            actual = self.app.handle(request, self.users["lab_op"])
        expected = self.model.step(
            request, self.users["lab_op"], execution_event="failed"
        )
        self.assertEqual(actual, expected)
        self.assertEqual(
            state_view(self.app.state), state_view(self.model.state)
        )

    def test_database_failure_rolls_back_policy(self):
        self.open("lab_admin", "policy_admin")
        before = deepcopy(self.app.state)
        self.storage.connection.set_authorizer(
            lambda action, table, *_: sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_INSERT and table == "roles"
            else sqlite3.SQLITE_OK
        )
        try:
            result = self.app.handle(
                self.request(
                    "lab_admin", "roles.create", {"role": "uncommitted"}
                ),
                self.users["lab_admin"],
            )
        finally:
            self.storage.connection.set_authorizer(None)
        self.assertEqual(result["reason"], "STORAGE_ERROR")
        self.assertEqual(self.app.state.policy, before.policy)
        self.assertEqual(self.storage.load().policy, before.policy)

    def test_audit_does_not_contain_session_credentials(self):
        token = self.open("lab_audit", "auditor")
        self.call("lab_audit", "audit.tail", {"lines": 100})
        records = self.storage.audit_tail(100)
        serialized = json.dumps(records)
        self.assertNotIn(token, serialized)
        self.assertTrue(any(r["op"] == "audit.tail" for r in records))

    def test_audit_view_contains_only_completed_requests(self):
        self.open("lab_audit", "auditor")
        result = self.call("lab_audit", "audit.tail", {"lines": 100})
        self.assertTrue(result["data"])
        self.assertTrue(all(
            row["outcome"] != "PENDING" for row in result["data"]
        ))

    def test_old_session_tables_are_removed_without_losing_policy(self):
        policy = deepcopy(self.app.state.policy)
        self.storage.connection.executescript("""
            CREATE TABLE sessions (
                token_hash TEXT PRIMARY KEY, uid INTEGER REFERENCES users(uid)
            );
            CREATE TABLE session_roles (
                token_hash TEXT REFERENCES sessions(token_hash),
                role TEXT REFERENCES roles(name)
            );
        """)
        with self.storage.connection:
            self.storage.connection.execute(
                "INSERT INTO sessions VALUES ('old-token', ?)",
                (self.users["lab_op"],),
            )
            self.storage.connection.execute(
                "INSERT INTO session_roles VALUES ('old-token', 'operator')"
            )
        reopened = Storage(self.data / "state.db")
        self.addCleanup(reopened.close)
        restored = reopened.load()
        self.assertEqual(restored.policy, policy)
        self.assertFalse(restored.sessions)

    def test_sessions_and_read_requests_do_not_rewrite_policy(self):
        with patch.object(self.storage, "save") as save:
            self.open("lab_op", "operator")
            self.call("lab_op", "services.status", {"service": SERVICES[0]})
            self.call("lab_op", "services.start", {"service": SERVICES[0]})
            save.assert_not_called()
        self.assertFalse(self.storage.load().sessions)

    def test_generated_request_traces_match_independent_model(self):
        self.open("lab_admin", "policy_admin")
        self.open("lab_op", "operator")
        self.open("lab_eng", "senior_operator")
        generator = random.Random(42)
        for _ in range(150):
            if generator.random() < 0.3:
                role = generator.choice(("viewer", "operator", "auditor"))
                operation = generator.choice(("roles.assign", "roles.revoke"))
                self.admin(operation, {
                    "user": "lab_dual", "role": role,
                })
            elif generator.random() < 0.4:
                roles = generator.sample(["viewer", "operator", "auditor"], 2)
                self.call("lab_dual", "session.open", {"roles": roles})
            else:
                action = generator.choice(
                    ("status", "start", "stop", "restart")
                )
                self.call(
                    generator.choice(("lab_op", "lab_eng", "lab_dual")),
                    "services." + action,
                    {"service": generator.choice(SERVICES)},
                )

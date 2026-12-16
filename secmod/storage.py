import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from .domain import Policy, State, User


SCHEMA = """
DROP TABLE IF EXISTS session_roles;
DROP TABLE IF EXISTS sessions;
CREATE TABLE IF NOT EXISTS users (
    uid INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
);
CREATE TABLE IF NOT EXISTS roles (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS user_roles (
    uid INTEGER REFERENCES users(uid), role TEXT REFERENCES roles(name),
    PRIMARY KEY (uid, role)
);
CREATE TABLE IF NOT EXISTS role_permissions (
    role TEXT REFERENCES roles(name), action TEXT, resource TEXT,
    PRIMARY KEY (role, action, resource)
);
CREATE TABLE IF NOT EXISTS role_edges (
    senior TEXT REFERENCES roles(name), junior TEXT REFERENCES roles(name),
    PRIMARY KEY (senior, junior)
);
CREATE TABLE IF NOT EXISTS constraints (
    kind TEXT CHECK (kind IN ('SSD', 'DSD')),
    first TEXT REFERENCES roles(name), second TEXT REFERENCES roles(name),
    CHECK (first < second), PRIMARY KEY (kind, first, second)
);
CREATE TABLE IF NOT EXISTS service_config (
    service TEXT PRIMARY KEY,
    interval INTEGER CHECK (interval BETWEEN 1 AND 3600)
);
CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value INTEGER);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, time_utc TEXT NOT NULL, uid INTEGER,
    active_roles TEXT NOT NULL, op TEXT NOT NULL, resource TEXT,
    policy_version INTEGER NOT NULL, decision TEXT NOT NULL,
    reason TEXT NOT NULL, outcome TEXT NOT NULL
);
"""


class Storage:
    def __init__(self, path: Path):
        self.connection = sqlite3.connect(path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript(SCHEMA)

    def close(self) -> None:
        self.connection.close()

    def initialized(self) -> bool:
        row = self.connection.execute(
            "SELECT 1 FROM metadata WHERE key = 'policy_version'"
        ).fetchone()
        return row is not None

    def save(self, state: State, audit_id: int | None = None) -> None:
        policy = state.policy
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            for name in (
                "user_roles", "role_permissions", "role_edges", "constraints",
                "roles", "users", "service_config",
            ):
                self.connection.execute(f"DELETE FROM {name}")
            self.connection.executemany(
                "INSERT INTO users VALUES (?, ?, ?)",
                [(u.uid, u.name, u.enabled) for u in policy.users.values()],
            )
            self.connection.executemany(
                "INSERT INTO roles VALUES (?)", [(r,) for r in policy.roles]
            )
            self.connection.executemany(
                "INSERT INTO user_roles VALUES (?, ?)", policy.assignments
            )
            self.connection.executemany(
                "INSERT INTO role_permissions VALUES (?, ?, ?)",
                [
                    (role, action, resource)
                    for role, grants in policy.roles.items()
                    for action, resource in grants
                ],
            )
            self.connection.executemany(
                "INSERT INTO role_edges VALUES (?, ?)", policy.hierarchy
            )
            self.connection.executemany(
                "INSERT INTO constraints VALUES (?, ?, ?)",
                [
                    (kind, *pair)
                    for kind, pairs in (
                        ("SSD", policy.ssd), ("DSD", policy.dsd)
                    )
                    for pair in pairs
                ],
            )
            self.connection.executemany(
                "INSERT INTO service_config VALUES (?, ?)",
                state.intervals.items(),
            )
            self.connection.execute(
                "INSERT OR REPLACE INTO metadata VALUES ('policy_version', ?)",
                (policy.version,),
            )
            if audit_id is not None:
                self.connection.execute(
                    "UPDATE audit SET outcome = 'OK' WHERE id = ?", (audit_id,)
                )

    def load(self) -> State:
        def rows(name):
            return self.connection.execute(f"SELECT * FROM {name}").fetchall()

        policy = Policy(
            users={
                r["uid"]: User(r["uid"], r["name"], bool(r["enabled"]))
                for r in rows("users")
            },
            roles={r["name"]: set() for r in rows("roles")},
            assignments={(r["uid"], r["role"]) for r in rows("user_roles")},
            hierarchy={(r["senior"], r["junior"]) for r in rows("role_edges")},
        )
        for row in rows("role_permissions"):
            policy.roles[row["role"]].add((row["action"], row["resource"]))
        for row in rows("constraints"):
            pairs = policy.ssd if row["kind"] == "SSD" else policy.dsd
            pairs.add((row["first"], row["second"]))
        policy.version = self.connection.execute(
            "SELECT value FROM metadata WHERE key = 'policy_version'"
        ).fetchone()[0]
        return State(
            policy=policy,
            intervals={
                r["service"]: r["interval"] for r in rows("service_config")
            },
        )

    def begin_audit(
        self, uid: int, roles: list[str], op: str, resource: str,
        version: int, decision: str = "ALLOW", reason: str = "OK",
    ) -> int:
        with self.connection:
            cursor = self.connection.execute(
                "INSERT INTO audit "
                "(time_utc, uid, active_roles, op, resource, "
                "policy_version, decision, reason, outcome) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (datetime.now(UTC).isoformat(), uid, json.dumps(roles), op,
                 resource, version, decision, reason, "PENDING"),
            )
        return cursor.lastrowid

    def finish_audit(
        self, audit_id: int, outcome: str, decision: str = "ALLOW",
        reason: str = "OK",
    ) -> None:
        with self.connection:
            self.connection.execute(
                "UPDATE audit SET outcome = ?, decision = ?, reason = ? "
                "WHERE id = ?", (outcome, decision, reason, audit_id),
            )

    def interrupt_pending(self) -> None:
        with self.connection:
            self.connection.execute(
                "UPDATE audit SET outcome = 'INTERRUPTED' "
                "WHERE outcome = 'PENDING'"
            )

    def audit_tail(self, limit: int) -> list[dict]:
        rows = self.connection.execute(
            "SELECT * FROM audit WHERE outcome != 'PENDING' "
            "ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        result = []
        for row in reversed(rows):
            record = dict(row)
            record["active_roles"] = json.loads(record["active_roles"])
            result.append(record)
        return result

import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

from secmod.seed import initialize
from secmod.cli import exchange
from secmod.storage import Storage

from .support import USERS, wait_for


class ServerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.users = USERS | {"lab_op": os.getuid()}
        self.data = self.root / "data"
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "document.txt").write_text("integration")
        initialize(self.data, self.users)
        self.socket = self.root / "control.sock"
        self.config = self.root / "stand.json"
        self.config.write_text(json.dumps({
            "data_dir": str(self.data), "source_dir": str(self.source),
            "socket_path": str(self.socket), "client_gid": os.getgid(),
        }))
        self.daemon = None
        self.addCleanup(self.stop_daemon)
        self.start_daemon()

    def start_daemon(self):
        self.daemon = subprocess.Popen(
            [sys.executable, "-m", "secmod.daemon",
             "--config", str(self.config)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        wait_for(lambda: select.select([self.daemon.stdout], [], [], 0)[0])
        ready = self.daemon.stdout.readline()
        self.assertTrue(ready.startswith(b"Listening:"))

    def stop_daemon(self):
        if self.daemon:
            self.daemon.terminate()
            _, errors = self.daemon.communicate(timeout=10)
            self.assertEqual(self.daemon.returncode, 0, errors.decode())
            self.daemon = None

    def test_cli_socket_service_and_revoked_restart_session(self):
        base = [
            sys.executable, "-m", "secmod.cli", "--socket", str(self.socket),
            "--session-file", str(self.root / "session/token"),
        ]
        opened = subprocess.run(
            base + ["session", "open", "--roles", "operator"],
            capture_output=True, text=True, check=True,
        )
        self.assertNotIn('"token"', opened.stdout)
        started = subprocess.run(
            base + ["services", "start", "backup-agent"],
            capture_output=True, text=True, check=True,
        )
        state = json.loads(started.stdout)["data"]["state"]
        self.assertEqual(state, "running")
        denied = subprocess.run(
            base + ["services", "stop", "integrity-checker"],
            capture_output=True, text=True,
        )
        self.assertEqual(denied.returncode, 2)
        self.assertEqual(json.loads(denied.stdout)["reason"], "NO_PERMISSION")
        self.stop_daemon()
        self.start_daemon()
        stale = subprocess.run(
            base + ["whoami"], capture_output=True, text=True
        )
        self.assertEqual(stale.returncode, 2)
        reason = json.loads(stale.stdout)["reason"]
        self.assertEqual(reason, "SESSION_NOT_FOUND")

    def test_direct_socket_requests_do_not_bypass_checks(self):
        opened = exchange(self.socket, {
            "op": "session.open", "args": {"roles": ["operator"]},
        })
        token = opened["data"]["token"]
        request = {
            "op": "services.stop", "token": token,
            "args": {"service": "integrity-checker"},
        }
        self.assertEqual(exchange(self.socket, request)["status"], "DENY")
        response = exchange(self.socket, request | {"uid": 0})
        self.assertEqual(response["status"], "INVALID")
        self.assertEqual(exchange(self.socket, {
            "op": "session.open", "args": {"roles": ["policy_admin"]},
        })["reason"], "ROLE_NOT_ASSIGNED")

    def test_second_daemon_does_not_interrupt_the_running_instance(self):
        storage = Storage(self.data / "state.db")
        self.addCleanup(storage.close)
        audit_id = storage.begin_audit(
            os.getuid(), [], "test.pending", "", 1
        )
        second = subprocess.run(
            [sys.executable, "-m", "secmod.daemon",
             "--config", str(self.config)],
            capture_output=True, timeout=10,
        )
        self.assertNotEqual(second.returncode, 0)
        outcome = storage.connection.execute(
            "SELECT outcome FROM audit WHERE id = ?", (audit_id,)
        ).fetchone()[0]
        self.assertEqual(outcome, "PENDING")
        response = exchange(self.socket, {
            "op": "session.open", "args": {"roles": ["operator"]},
        })
        self.assertEqual(response["status"], "OK")

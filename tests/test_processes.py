import json
import os
from pathlib import Path
import signal
import tempfile
import unittest

from secmod.archive import snapshots
from secmod.seed import initialize
from secmod.config import Settings
from secmod.storage import Storage
from secmod.supervisor import Supervisor

from .support import USERS, wait_for


class ProcessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "data"
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "document.txt").write_text("original")
        initialize(self.data, USERS)
        settings = Settings(
            self.data, self.source, self.root / "socket", os.getgid()
        )
        self.supervisor = Supervisor(settings)
        self.addCleanup(self.supervisor.close)

    def test_real_copy_check_and_process_lifecycle(self):
        self.supervisor.start("backup-agent")
        pid = self.supervisor.pid("backup-agent")
        self.supervisor.start("backup-agent")
        self.assertEqual(self.supervisor.pid("backup-agent"), pid)
        directory = wait_for(lambda: snapshots(self.data / "archive"))[0]
        copied_text = (directory / "files/document.txt").read_text()
        self.assertEqual(copied_text, "original")
        storage = Storage(self.data / "state.db")
        self.addCleanup(storage.close)
        with storage.connection as database:
            database.execute(
                "UPDATE service_config SET interval = 1 WHERE service = ?",
                ("integrity-checker",),
            )
        self.supervisor.start("integrity-checker")
        wait_for(lambda: self.supervisor.logs("integrity-checker", 100))
        (directory / "files/document.txt").write_text("damaged")
        wait_for(lambda: any(
            json.loads(line)["status"] == "MODIFIED"
            for line in self.supervisor.logs("integrity-checker", 100)
        ))
        self.supervisor.stop("backup-agent")
        self.assertIsNone(self.supervisor.pid("backup-agent"))
        self.supervisor.stop("backup-agent")
        self.assertEqual(self.supervisor.states["backup-agent"], "stopped")

    def test_unexpected_exit_and_restart(self):
        self.supervisor.start("backup-agent")
        child = self.supervisor.children["backup-agent"]
        os.kill(child.pid, signal.SIGKILL)
        child.wait(timeout=5)
        self.assertEqual(self.supervisor.poll(), ["backup-agent"])
        self.assertEqual(self.supervisor.states["backup-agent"], "failed")
        self.supervisor.perform("restart", "backup-agent")
        self.assertEqual(self.supervisor.states["backup-agent"], "running")
        self.assertNotEqual(self.supervisor.pid("backup-agent"), child.pid)

    def test_parent_pipe_closure_terminates_worker(self):
        self.supervisor.start("backup-agent")
        child = self.supervisor.children["backup-agent"]
        child.stdin.close()
        child.wait(timeout=5)
        self.assertEqual(child.returncode, 0)

    def test_worker_lock_prevents_duplicate_instance(self):
        other = Supervisor(self.supervisor.settings)
        self.addCleanup(other.close)
        self.supervisor.start("backup-agent")
        with self.assertRaises(OSError):
            other.start("backup-agent")
        self.assertEqual(other.states["backup-agent"], "failed")
        self.assertIsNotNone(self.supervisor.pid("backup-agent"))

    def test_copy_failure_is_logged_without_crashing_worker(self):
        self.source.rename(self.root / "moved-source")
        self.supervisor.start("backup-agent")
        lines = wait_for(lambda: self.supervisor.logs("backup-agent", 100))
        self.assertEqual(json.loads(lines[-1])["status"], "ERROR")
        self.assertIsNotNone(self.supervisor.pid("backup-agent"))

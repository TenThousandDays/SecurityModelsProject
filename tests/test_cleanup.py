from contextlib import redirect_stdout
import grp
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import cleanup_stand as cleanup


class CleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.recorded = dict(zip(cleanup.USERS, range(20001, 20008)))
        self.recorded["lab_op"] = os.getuid() or 1000
        self.marker = self.root / "etc/installed.json"
        self.marker.parent.mkdir()
        self.marker.parent.chmod(0o755)
        self.marker.write_text(json.dumps(self.recorded))
        self.marker.chmod(0o644)
        self.directories = tuple(self.root / name for name in (
            "code", "data", "runtime", "source",
        ))
        for directory in self.directories:
            directory.mkdir()
            (directory / "stand-file").write_text("stand")
        binaries = self.root / "bin"
        binaries.mkdir()
        self.wrappers = {
            binaries / path.name: content
            for path, content in cleanup.WRAPPERS.items()
        }
        for path, content in self.wrappers.items():
            path.write_text(content)
        self.accounts = {}
        self.groups = {}
        for index, (name, uid) in enumerate(self.recorded.items()):
            gid = 30000 + index
            home = self.root / "homes" / name
            self.accounts[name] = pwd.struct_passwd((
                name, "x", uid, gid, "", str(home), "/bin/bash",
            ))
            self.groups[name] = grp.struct_group((name, "x", gid, []))
        self.home = Path(self.accounts["lab_op"].pw_dir)
        self.home.mkdir(parents=True)
        (self.home / "session").write_text("token")
        if os.getuid() == 0:
            os.chown(self.home, self.recorded["lab_op"], -1)
        self.groups["secmod-clients"] = grp.struct_group((
            "secmod-clients", "x", 40000, list(cleanup.USERS),
        ))
        self.unrelated = self.root / "unrelated.txt"
        self.unrelated.write_text("keep")
        replacements = {
            "MARKER": self.marker, "DIRECTORIES": self.directories,
            "WRAPPERS": self.wrappers,
        }
        for name, value in replacements.items():
            self.start_patch(patch.object(cleanup, name, value))
        self.start_patch(patch.object(
            cleanup.pwd, "getpwnam", side_effect=self.accounts.__getitem__
        ))
        self.start_patch(patch.object(
            cleanup.pwd, "getpwuid", side_effect=self.account_by_uid
        ))
        self.start_patch(patch.object(
            cleanup.pwd, "getpwall",
            side_effect=lambda: list(self.accounts.values()),
        ))
        self.start_patch(patch.object(
            cleanup.grp, "getgrnam", side_effect=self.groups.__getitem__
        ))
        self.commands = self.start_patch(patch.object(
            cleanup.subprocess, "run", side_effect=self.system_command
        ))
        self.start_patch(patch.dict(os.environ, {"SUDO_UID": "999999"}))

    def start_patch(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def account_by_uid(self, uid):
        for account in self.accounts.values():
            if account.pw_uid == uid:
                return account
        raise KeyError(uid)

    def system_command(self, arguments, **_):
        if arguments[0] in {"pkill", "pgrep"}:
            return subprocess.CompletedProcess(arguments, 1, "", "")
        if arguments[0] == "userdel":
            self.accounts.pop(arguments[-1])
        elif arguments[0] == "groupdel":
            self.groups.pop(arguments[-1])
        else:
            raise AssertionError(arguments)
        return subprocess.CompletedProcess(arguments, 0, "", "")

    def perform(self, dry_run=False):
        with redirect_stdout(io.StringIO()) as output:
            cleanup.cleanup(self.recorded, dry_run)
        return output.getvalue()

    def test_cleanup_removes_only_stand_resources(self):
        self.assertIn("Stand removed", self.perform())
        self.assertFalse(self.accounts)
        self.assertFalse(self.groups)
        self.assertFalse(self.home.exists())
        self.assertFalse(self.marker.parent.exists())
        self.assertTrue(all(not path.exists() for path in self.directories))
        self.assertTrue(all(not path.exists() for path in self.wrappers))
        self.assertEqual(self.unrelated.read_text(), "keep")
        arguments = [call.args[0] for call in self.commands.call_args_list]
        self.assertIn(("userdel", "secmodd"), arguments)

    def test_dry_run_keeps_accounts_files_and_processes(self):
        output = self.perform(dry_run=True)
        self.assertIn("Delete user: lab_op", output)
        self.assertIn(str(self.marker.parent), output)
        self.commands.assert_not_called()
        self.assertEqual(set(self.accounts), set(cleanup.USERS))
        self.assertTrue(self.home.exists())
        self.assertTrue(self.marker.exists())

    def test_changed_uid_is_rejected_before_any_mutation(self):
        account = self.accounts["lab_op"]
        values = list(account)
        values[2] += 100
        self.accounts["lab_op"] = pwd.struct_passwd(values)
        with self.assertRaisesRegex(SystemExit, "UID changed"):
            self.perform()
        self.commands.assert_not_called()
        self.assertTrue(self.marker.exists())

    def test_unrelated_group_member_is_preserved(self):
        self.groups["secmod-clients"].gr_mem.append("outsider")
        with self.assertRaisesRegex(SystemExit, "unrelated users"):
            self.perform()
        self.commands.assert_not_called()
        self.assertTrue(self.home.exists())

    def test_replaced_wrapper_is_preserved(self):
        path = next(iter(self.wrappers))
        path.write_text("unrelated command")
        with self.assertRaisesRegex(SystemExit, "command was replaced"):
            self.perform()
        self.commands.assert_not_called()
        self.assertEqual(path.read_text(), "unrelated command")

    def test_directory_symlink_does_not_delete_its_target(self):
        directory = self.directories[0]
        shutil.rmtree(directory)
        directory.symlink_to(self.unrelated.parent, target_is_directory=True)
        with self.assertRaisesRegex(SystemExit, "Unsafe stand directory"):
            self.perform()
        self.commands.assert_not_called()
        self.assertEqual(self.unrelated.read_text(), "keep")

    def test_partial_cleanup_can_be_completed(self):
        del self.accounts["lab_view"]
        del self.groups["lab_view"]
        next(iter(self.wrappers)).unlink()
        shutil.rmtree(self.directories[0])
        self.perform()
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.accounts)
        self.assertFalse(self.groups)

    def test_failed_command_preserves_marker_for_retry(self):
        self.commands.side_effect = lambda args, **_: (
            subprocess.CompletedProcess(args, 1, "", "cannot delete account")
            if args[0] == "userdel" else self.system_command(args)
        )
        with self.assertRaisesRegex(SystemExit, "cannot delete account"):
            self.perform()
        self.assertTrue(self.marker.exists())
        self.assertTrue(all(path.exists() for path in self.directories))

    def test_home_failure_keeps_account_available_for_retry(self):
        original_rmtree = shutil.rmtree

        def remove(path):
            if Path(path) == self.home:
                raise PermissionError("Cannot remove home")
            original_rmtree(path)

        with patch.object(shutil, "rmtree", side_effect=remove):
            with self.assertRaisesRegex(PermissionError, "Cannot remove home"):
                self.perform()
        self.assertIn("lab_op", self.accounts)
        self.assertTrue(self.marker.exists())
        self.perform()
        self.assertFalse(self.home.exists())
        self.assertFalse(self.accounts)

    def test_stubborn_processes_prevent_deletion(self):
        with patch.object(cleanup, "wait_for_processes", return_value=False):
            with self.assertRaisesRegex(SystemExit, "still running"):
                self.perform()
        signals = [call.args[0][1] for call in self.commands.call_args_list]
        self.assertEqual(signals, ["-TERM", "-KILL"])
        self.assertTrue(self.marker.exists())
        self.assertEqual(set(self.accounts), set(cleanup.USERS))

    def test_root_required_for_actual_cleanup(self):
        with patch.object(sys, "argv", ["cleanup_stand.py"]):
            with patch.object(cleanup.os, "geteuid", return_value=1000):
                with self.assertRaisesRegex(SystemExit, "Run with sudo"):
                    cleanup.main()
        self.commands.assert_not_called()

    def test_laboratory_caller_can_preview_but_cannot_kill_own_session(self):
        caller_uid = str(self.recorded["lab_op"])
        with patch.dict(os.environ, {"SUDO_UID": caller_uid}):
            self.perform(dry_run=True)
            with self.assertRaisesRegex(SystemExit, "non-laboratory account"):
                self.perform()
        self.commands.assert_not_called()
        self.assertTrue(self.marker.exists())

    def test_missing_marker_is_a_noop(self):
        self.marker.unlink()
        self.assertIsNone(cleanup.read_installation())
        self.commands.assert_not_called()

    def test_invalid_marker_cannot_target_root_or_reused_uids(self):
        original_lstat = Path.lstat
        original_fstat = os.fstat

        def root_owned(info):
            values = list(info)
            values[4] = 0
            return os.stat_result(values)

        def trusted_lstat(path):
            return root_owned(original_lstat(path))

        def trusted_fstat(descriptor):
            return root_owned(original_fstat(descriptor))

        payloads = (
            self.recorded | {"lab_op": 0},
            self.recorded | {"lab_op": True},
            self.recorded | {"lab_op": self.recorded["lab_view"]},
            {"root": 0},
        )
        with patch.object(Path, "lstat", trusted_lstat):
            with patch.object(os, "fstat", trusted_fstat):
                for payload in payloads:
                    with self.subTest(payload=payload):
                        self.marker.write_text(json.dumps(payload))
                        with self.assertRaisesRegex(
                            SystemExit, "Invalid installation marker"
                        ):
                            cleanup.read_installation()
                self.marker.write_text(json.dumps(self.recorded))
                self.assertEqual(cleanup.read_installation(), self.recorded)
        self.commands.assert_not_called()

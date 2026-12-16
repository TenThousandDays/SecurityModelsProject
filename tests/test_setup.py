import json
from pathlib import Path
import pwd
import stat
import tempfile
import unittest
from unittest.mock import patch

from scripts import setup_stand as setup
from secmod.seed import initialize
from secmod.storage import Storage


class SetupTests(unittest.TestCase):
    def test_reinstall_preserves_data_and_shared_directory_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "opt/secmod"
            data = root / "var/lib/secmod"
            source = root / "srv/secmod/source"
            marker = root / "etc/secmod/installed.json"
            binaries = root / "usr/local/bin"
            binaries.mkdir(parents=True)
            binaries.chmod(0o750)
            accounts = {
                name: pwd.struct_passwd((
                    name, "x", 20001 + index, 30001 + index, "",
                    f"/home/{name}", "/bin/bash",
                ))
                for index, name in enumerate((*setup.USERS, "secmodd"))
            }
            users = {name: accounts[name].pw_uid for name in setup.USERS}

            def rooted_path(value):
                return root / Path(value).relative_to("/")

            def bootstrap(arguments, cwd, check):
                module = arguments[arguments.index("-m") + 1]
                self.assertEqual(module, "secmod.seed")
                self.assertTrue((cwd / "secmod/seed.py").is_file())
                self.assertEqual(Path(arguments[-1]), data)
                initialize(data, users)

            with (
                patch.object(setup, "Path", side_effect=rooted_path),
                patch.object(setup, "MARKER", marker),
                patch.object(setup, "create_accounts"),
                patch.object(setup.os, "geteuid", return_value=0),
                patch.object(setup.os, "umask"),
                patch.object(setup.os, "chown"),
                patch("builtins.print"),
                patch.object(
                    setup.pwd, "getpwnam", side_effect=accounts.__getitem__
                ),
                patch.object(setup.grp, "getgrnam") as group,
                patch.object(setup.subprocess, "run", side_effect=bootstrap),
            ):
                group.return_value.gr_gid = 40000
                setup.main()
                config = json.loads((marker.parent / "stand.json").read_text())
                self.assertEqual(config["data_dir"], str(data))
                self.assertEqual(config["source_dir"], str(source))
                document_mode = (source / "document.txt").stat().st_mode
                self.assertEqual(stat.S_IMODE(document_mode), 0o640)
                self.assertTrue((binaries / "secctl").is_file())
                source.joinpath("document.txt").write_text("changed")
                data.joinpath("keep.txt").write_text("keep")
                code.joinpath("secmod/obsolete.py").write_text("obsolete")
                storage = Storage(data / "state.db")
                try:
                    state = storage.load()
                    state.intervals["backup-agent"] = 17
                    storage.save(state)
                    setup.main()
                    self.assertEqual(
                        storage.load().intervals["backup-agent"], 17
                    )
                finally:
                    storage.close()
                self.assertEqual(
                    (source / "document.txt").read_text(), "changed"
                )
                self.assertEqual((data / "keep.txt").read_text(), "keep")
                self.assertFalse((code / "secmod/obsolete.py").exists())
                self.assertEqual(stat.S_IMODE(binaries.stat().st_mode), 0o750)

    def test_creates_system_accounts_and_reuses_recorded_uids(self):
        accounts = {}

        def provision(*arguments):
            if arguments[0] == "useradd":
                name = arguments[-1]
                uid = 20001 + len(accounts)
                accounts[name] = pwd.struct_passwd((
                    name, "x", uid, uid, "", f"/home/{name}", "/bin/bash",
                ))

        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "etc/installed.json"
            with (
                patch.object(setup, "MARKER", marker),
                patch.object(setup, "run", side_effect=provision) as commands,
                patch.object(
                    setup.pwd, "getpwnam", side_effect=accounts.__getitem__
                ),
                patch.object(setup.grp, "getgrnam", side_effect=KeyError),
            ):
                setup.create_accounts()
                created = [
                    call.args for call in commands.call_args_list
                    if call.args[0] == "useradd"
                ]
                self.assertEqual(
                    {args[-1] for args in created}, {*setup.USERS, "secmodd"}
                )
                for args in created:
                    self.assertIn("--system", args)
                    if args[-1] != "secmodd":
                        self.assertIn("--create-home", args)
                self.assertEqual(json.loads(marker.read_text()), {
                    name: account.pw_uid for name, account in accounts.items()
                })
                commands.reset_mock()
                setup.create_accounts()
                commands.assert_not_called()

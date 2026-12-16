import json
import os
from pathlib import Path
import tempfile
import unittest

from secmod.archive import create_snapshot, snapshots, verify_snapshot


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.archive = self.root / "archive"
        (self.source / "document.txt").write_text("version one")

    def snapshot(self):
        result = create_snapshot(self.source, self.archive)
        self.assertEqual(result["status"], "CREATED")
        return self.archive / result["version"]

    def test_full_versions_and_unchanged_input(self):
        first = self.snapshot()
        self.assertEqual(verify_snapshot(first)[0]["status"], "OK")
        result = create_snapshot(self.source, self.archive)
        self.assertEqual(result["status"], "UNCHANGED")
        replacement = self.source / "replacement"
        replacement.write_text("version two")
        replacement.replace(self.source / "document.txt")
        second = self.snapshot()
        self.assertEqual(len(snapshots(self.archive)), 2)
        first_text = (first / "files/document.txt").read_text()
        second_text = (second / "files/document.txt").read_text()
        self.assertEqual(first_text, "version one")
        self.assertEqual(second_text, "version two")

    def test_modified_missing_and_unexpected_files(self):
        directory = self.snapshot()
        copied = directory / "files/document.txt"
        copied.write_text("damaged")
        self.assertEqual(verify_snapshot(directory)[0]["status"], "MODIFIED")
        copied.unlink()
        self.assertEqual(verify_snapshot(directory)[0]["status"], "MISSING")
        (directory / "files/extra.txt").write_text("extra")
        self.assertEqual({r["status"] for r in verify_snapshot(directory)}, {
            "MISSING", "UNEXPECTED",
        })

    def test_unsafe_and_duplicate_manifest_entries(self):
        directory = self.snapshot()
        path = directory / "manifest.json"
        original = json.loads(path.read_text())
        for name in ("../outside", "/outside", ".", "..", "bad\x00name"):
            manifest = json.loads(json.dumps(original))
            manifest["files"][0]["name"] = name
            path.write_text(json.dumps(manifest))
            result = verify_snapshot(directory)
            self.assertEqual(result[0]["status"], "INVALID_MANIFEST")
        original["files"] *= 2
        path.write_text(json.dumps(original))
        result = verify_snapshot(directory)
        self.assertEqual(result[0]["status"], "INVALID_MANIFEST")

    def test_source_links_directories_and_special_files_are_skipped(self):
        secret = self.root / "secret"
        secret.write_text("outside source")
        (self.source / "link").symlink_to(secret)
        (self.source / "directory").mkdir()
        os.mkfifo(self.source / "fifo")
        result = create_snapshot(self.source, self.archive)
        self.assertEqual(set(result["skipped"]), {"link", "directory", "fifo"})
        copied = self.archive / result["version"] / "files"
        self.assertEqual([p.name for p in copied.iterdir()], ["document.txt"])

    def test_unpublished_versions_and_archive_symlinks_are_ignored(self):
        directory = self.snapshot()
        (self.archive / ".tmp-unfinished").mkdir()
        (self.archive / "linked-version").symlink_to(
            directory, target_is_directory=True
        )
        self.assertEqual(snapshots(self.archive), [directory])

    def test_checker_does_not_follow_file_or_manifest_symlinks(self):
        directory = self.snapshot()
        file = directory / "files/document.txt"
        file.unlink()
        file.symlink_to(self.source / "document.txt")
        self.assertEqual(verify_snapshot(directory)[0]["status"], "MODIFIED")
        manifest = directory / "manifest.json"
        manifest.unlink()
        manifest.symlink_to(self.source / "document.txt")
        result = verify_snapshot(directory)
        self.assertEqual(result[0]["status"], "INVALID_MANIFEST")

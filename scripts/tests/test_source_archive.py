import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import hashlib
import json
import time
import zipfile

import sys
if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from unittest.mock import patch

from scripts.create_source_archive import (ROOT, check, included, newest_source, path_mtime, source_digest,
                                           stamp, stamp_line, tree_digest, verify, write_stamp_file, source_files, markdown_files)


class SourceArchiveSafetyTests(unittest.TestCase):
    def test_excludes_credentials_builds_and_out_of_tree_files(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            base = Path(directory)
            private_names = [".netrc", ".git-credentials", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "id_ecdsa"]
            for name in private_names:
                path = base / name
                path.write_text("secret", encoding="utf-8")
                self.assertFalse(included(path, ROOT / "serein-source.zip"), name)
            ssh_key = base / ".ssh" / "id_rsa"
            ssh_key.parent.mkdir()
            ssh_key.write_text("secret", encoding="utf-8")
            self.assertFalse(included(ssh_key, ROOT / "serein-source.zip"))
            build_file = base / "build" / "output.txt"
            build_file.parent.mkdir()
            build_file.write_text("generated", encoding="utf-8")
            self.assertFalse(included(build_file, ROOT / "serein-source.zip"))
            outside = Path(tempfile.gettempdir()) / "not-in-source-archive.txt"
            self.assertFalse(included(outside, ROOT / "serein-source.zip"))

    def test_excludes_existing_private_notes_without_excluding_public_docs(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            with patch("scripts.create_source_archive.ROOT", base):
                for relative in ("plans/design.md", "docs/notes.txt", "AUDIT-call-system.md", "callsystem.txt", "README.md"):
                    path = base / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("fixture", encoding="utf-8")
                    self.assertEqual(included(path, base / "source.zip"), relative == "README.md", relative)

    def test_source_walk_prunes_generated_private_and_symlinked_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for rel in ("README.md", "src/public.md", "src/logic.js", "target/gen/ignore.md",
                        "src/node_modules/package.js", "docs/private.md", "plans/private.md"):
                path = base / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(rel, encoding="utf-8")
            (base / "alias").symlink_to(base / "src", target_is_directory=True)
            with patch("scripts.create_source_archive.ROOT", base):
                paths = {path.relative_to(base).as_posix() for path in source_files()}
                markdown = {path.relative_to(base).as_posix() for path in markdown_files()}
            self.assertEqual(paths, {"README.md", "src/public.md", "src/logic.js"})
            self.assertEqual(markdown, {"README.md", "src/public.md"})

    def test_includes_generated_wasm_runtime_when_present(self):
        wasm = ROOT / "frontend/web/serein_core.wasm"
        if wasm.exists():
            self.assertTrue(included(wasm, ROOT / "serein-source.zip"))

    def test_includes_documented_environment_example_but_not_real_env_file(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            base = Path(directory)
            sample = base / ".env.example"
            sample.write_text("EXAMPLE=1", encoding="utf-8")
            secret = base / ".env.production"
            secret.write_text("SECRET=value", encoding="utf-8")
            self.assertTrue(included(sample, ROOT / "serein-source.zip"))
            self.assertFalse(included(secret, ROOT / "serein-source.zip"))


class SourceArchiveEvidenceTests(unittest.TestCase):
    """0.5.83-dev: an archive must identify itself and say when it was built."""

    def test_shell_scripts_preserve_executable_mode_in_archive(self):
        archive = ROOT / "serein-source.zip"
        if not archive.is_file():
            self.skipTest("no canonical archive to check")
        with zipfile.ZipFile(archive) as opened:
            for rel in ("start.sh", "backend/start.sh", ".devcontainer/codespaces-setup.sh", "scripts/codespaces-check.sh"):
                info = opened.getinfo(f"{ROOT.name}/{rel}")
                mode = (info.external_attr >> 16) & 0o777
                self.assertEqual(mode, 0o755, f"{rel} must be executable (0o755) in ZIP, got {oct(mode)}")

    def test_entry_timestamps_are_real_not_1980(self):
        stamp = path_mtime(Path(__file__))
        self.assertGreaterEqual(stamp[0], 1980, "ZIP cannot store dates before 1980")
        self.assertEqual(stamp[0], time.localtime(Path(__file__).stat().st_mtime)[0],
                         "the entry carries the file's own year, not a fixed default")

    def test_source_digest_is_order_independent_and_content_sensitive(self):
        left = {"b.txt": "2", "a.txt": "1"}
        right = {"a.txt": "1", "b.txt": "2"}
        self.assertEqual(source_digest(left), source_digest(right))
        changed = {"a.txt": "1", "b.txt": "3"}
        self.assertNotEqual(source_digest(left), source_digest(changed))

    def test_verify_accepts_the_current_archive_and_rejects_a_stale_one(self):
        archive = ROOT / "serein-source.zip"
        if not archive.is_file():
            self.skipTest("no canonical archive to check")
        self.assertEqual(verify(archive), 0, "the shipped archive must match this working tree")

        # A copy with one byte changed must fail: this is the check that would have caught a
        # ZIP that was rebuilt before the last edits.
        with tempfile.TemporaryDirectory() as directory:
            tampered = Path(directory) / "serein-source.zip"
            tampered.write_bytes(archive.read_bytes())
            with zipfile.ZipFile(tampered) as source:
                items = [(info.filename, source.read(info.filename)) for info in source.infolist()]
            with zipfile.ZipFile(tampered, "w", zipfile.ZIP_DEFLATED) as target:
                for name, data in items:
                    if name.endswith("VERSION"):
                        data = data + b"junk\n"
                    target.writestr(name, data)
            self.assertNotEqual(verify(tampered), 0, "a mismatch with the tree must fail verification")

    def test_archive_embeds_a_manifest_identifying_the_build(self):
        archive = ROOT / "serein-source.zip"
        if not archive.is_file():
            self.skipTest("no canonical archive to check")
        with zipfile.ZipFile(archive) as opened:
            self.assertIn(f"{ROOT.name}/ARCHIVE_MANIFEST.json", opened.namelist())
            manifest = json.loads(opened.read(f"{ROOT.name}/ARCHIVE_MANIFEST.json"))
            version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(manifest["version"], version, "the archive says which build it is")
        self.assertEqual(manifest["entry_count"], len(
            [name for name in zipfile.ZipFile(archive).namelist() if not name.endswith("ARCHIVE_MANIFEST.json")]))
        self.assertEqual(len(manifest["source_sha256"]), 64)
        self.assertIn("private working notes", " ".join(manifest["excluded"]),
                      "the memory folder must be declared as excluded")


class SourceArchiveStampTests(unittest.TestCase):
    """0.5.85-dev: a build must be identifiable from one line, not from a file name or a date."""

    def _manifest(self):
        archive = ROOT / "serein-source.zip"
        if not archive.is_file():
            self.skipTest("no canonical archive to check")
        with zipfile.ZipFile(archive) as opened:
            return json.loads(opened.read(f"{ROOT.name}/ARCHIVE_MANIFEST.json")), archive

    def test_the_manifest_carries_a_build_identity(self):
        manifest, _ = self._manifest()
        self.assertRegex(manifest["build_id"], r"^[0-9a-f]{12}$")
        self.assertRegex(manifest["built_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertRegex(manifest["newest_source_mtime"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertIn("git_head", manifest)
        self.assertEqual(len(manifest["source_sha256"]), 64)

    def test_the_build_id_changes_with_the_content(self):
        manifest, _ = self._manifest()
        changed = dict(manifest, source_sha256="0" * 64)
        first = stamp_line(manifest, "a" * 64)
        second = stamp_line(changed, "a" * 64)
        self.assertNotEqual(first, second)
        self.assertIn("version=", first)
        self.assertIn(manifest["version"], first)

    def test_the_stamp_can_be_printed_without_rebuilding(self):
        manifest, archive = self._manifest()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(stamp(archive), 0)
        line = output.getvalue().strip()
        self.assertTrue(line.startswith("BUILD-STAMP: version="), line)
        self.assertIn(f"build_id={manifest['build_id']}", line)
        self.assertIn(f"entries={manifest['entry_count'] + 1}", line)

    def test_a_missing_archive_fails_the_stamp(self):
        with tempfile.TemporaryDirectory() as directory:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(stamp(Path(directory) / "absent.zip"), 2)


class SourceArchiveFreshnessTests(unittest.TestCase):
    """0.5.89-dev: "is this ZIP current?" must be answerable in one line, without a rebuild.

    The ZIP is rebuilt last in every batch, so between batches its own timestamp is always older
    than the newest edit. These tests pin the answer people actually need: does the archived
    content still match this tree?
    """

    def _archive(self):
        archive = ROOT / "serein-source.zip"
        if not archive.is_file():
            self.skipTest("no canonical archive to check")
        return archive

    def test_check_reports_the_canonical_archive_as_current(self):
        archive = self._archive()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(check(archive), 0, output.getvalue())
        self.assertIn("CURRENT", output.getvalue())
        self.assertIn("source_sha256", output.getvalue())

    def test_check_detects_a_stale_archive(self):
        archive = self._archive()
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            stale = Path(directory) / "serein-source.zip"
            with zipfile.ZipFile(archive) as source, zipfile.ZipFile(stale, "w") as target:
                for name in source.namelist():
                    if name.endswith("ARCHIVE_MANIFEST.json"):
                        manifest = json.loads(source.read(name))
                        manifest["source_sha256"] = "0" * 64
                        target.writestr(name, json.dumps(manifest))
                    else:
                        target.writestr(name, source.read(name))
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(check(stale), 3)
            self.assertIn("STALE", output.getvalue())
            self.assertIn("Rebuild before hand-off", output.getvalue())

    def test_check_fails_clearly_when_there_is_no_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            with contextlib.redirect_stderr(io.StringIO()) as error:
                self.assertEqual(check(Path(directory) / "absent.zip"), 2)
            self.assertIn("MISSING", error.getvalue())

    def test_check_fails_clearly_when_the_manifest_is_unreadable(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            broken = Path(directory) / "serein-source.zip"
            with zipfile.ZipFile(broken, "w") as archive:
                archive.writestr(f"{ROOT.name}/README.md", "no manifest here")
            with contextlib.redirect_stderr(io.StringIO()) as error:
                self.assertEqual(check(broken), 2)
            self.assertIn("BROKEN", error.getvalue())

    def test_tree_digest_matches_the_archived_source_digest(self):
        archive = self._archive()
        with zipfile.ZipFile(archive) as opened:
            manifest = json.loads(opened.read(f"{ROOT.name}/ARCHIVE_MANIFEST.json"))
        self.assertEqual(tree_digest(archive), manifest["source_sha256"])

    def test_the_newest_source_time_comes_from_inside_the_archive(self):
        archive = self._archive()
        with zipfile.ZipFile(archive) as opened:
            manifest = json.loads(opened.read(f"{ROOT.name}/ARCHIVE_MANIFEST.json"))
            stamps = [info.date_time for info in opened.infolist()
                      if not info.filename.endswith("ARCHIVE_MANIFEST.json")]
        expected = "%04d-%02d-%02dT%02d:%02d:%02dZ" % max(stamps)
        self.assertEqual(newest_source(archive), expected)
        self.assertEqual(newest_source(archive), manifest["newest_source_mtime"])

    def test_the_stamp_file_is_written_beside_the_archive_and_never_archived(self):
        archive = self._archive()
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            copy = Path(directory) / "serein-source.zip"
            copy.write_bytes(archive.read_bytes())
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(write_stamp_file(copy), 0, output.getvalue())
            stamp_path = Path(directory) / "ARCHIVE_STAMP.txt"
            self.assertTrue(stamp_path.is_file())
            body = stamp_path.read_text(encoding="utf-8")
            self.assertIn("STAMP-CHECK: version=", body)
            self.assertIn("scripts/create_source_archive.py --check", body)
            # The stamp describes the archive; if it were archived it would describe itself.
            self.assertFalse(included(stamp_path, ROOT / "serein-source.zip"))


if __name__ == "__main__":
    unittest.main()

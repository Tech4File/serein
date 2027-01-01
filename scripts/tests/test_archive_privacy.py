"""Release archive must not disclose local agent/workspace locations."""
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ArchivePrivacyTests(unittest.TestCase):
    def test_text_entries_do_not_disclose_local_workspace_paths(self):
        # Git checkouts intentionally omit ZIPs. Generate a real temporary archive
        # so the privacy gate runs in CI as well as in a source handoff.
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'source.zip'
            subprocess.run([sys.executable, str(ROOT / 'scripts/create_source_archive.py'), str(archive)],
                           cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
            self.check_archive(archive)

    def check_archive(self, archive):
        # Assemble markers to avoid reproducing them verbatim in the archive.
        needles = [b'/home/' + b'user/' + name for name in (b'agent', b'serein')]
        needles += [b'agent/' + name for name in (b'AGENT.md', b'CURRENT_STATE.md', b'CALL_')]
        with zipfile.ZipFile(archive) as zipped:
            for entry in zipped.infolist():
                if entry.file_size > 5_000_000:
                    continue
                data = zipped.read(entry)
                if b'\0' in data[:4096]:
                    continue
                for needle in needles:
                    self.assertNotIn(needle, data, f'{entry.filename} exposes a workspace reference')

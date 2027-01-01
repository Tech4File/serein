"""Release archive must not disclose local agent/workspace locations."""
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ArchivePrivacyTests(unittest.TestCase):
    def test_text_entries_do_not_disclose_local_workspace_paths(self):
        archive = ROOT / 'serein-source.zip'
        self.assertTrue(archive.is_file())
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

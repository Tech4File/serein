"""Mobile source-shape and JVM lifecycle checks; no device or iOS runtime."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class MobileCallLifecycleTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('javac') and shutil.which('java'), 'JDK required')
    def test_android_abandoned_connection_ownership(self):
        java = ROOT / 'apps/android/app/src/main/java/io/serein/chat/SereinCallConnectionAwait.java'
        test = ROOT / 'scripts/tests/java/io/serein/chat/SereinCallConnectionAwaitTest.java'
        with tempfile.TemporaryDirectory() as classes:
            subprocess.run(['javac', '-d', classes, str(java), str(test)], check=True)
            subprocess.run(['java', '-cp', classes, 'io.serein.chat.SereinCallConnectionAwaitTest'], check=True)

    def test_ios_audio_send_checks_stop_on_both_sides_of_suspension(self):
        source = (ROOT / 'apps/ios/SereinChat/SereinCallAudioMedia.swift').read_text()
        loop = source.split('for packet in packets {', 1)[1].split('nextObjectID = next', 1)[0]
        before, after = loop.split('try await controller.sendMediaObject', 1)
        self.assertIn('guard !closed else { return }', before)
        self.assertIn('guard !closed else { return }', after)

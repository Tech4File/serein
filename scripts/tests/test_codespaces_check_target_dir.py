import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipIf(os.name == 'nt', 'Requires a POSIX shell')
class CodespacesCheckTargetDirTests(unittest.TestCase):
    def run_fixture(self, target, installed):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / 'scripts/codespaces-check.sh'
            script.parent.mkdir(parents=True)
            script.write_bytes((ROOT / 'scripts/codespaces-check.sh').read_bytes())
            for relative in ('start.sh', 'backend/start.sh', '.devcontainer/codespaces-setup.sh',
                             'backend/tests/api-smoke.sh'):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('#!/bin/sh\n')
            bin_dir = root / 'fake-bin'
            bin_dir.mkdir()
            log = root / 'commands.log'
            commands = {
                'rustup': '''#!/bin/sh
printf 'rustup %s\\n' "$*" >> "$TEST_LOG"
if [ "$1 $2" = 'target list' ] && [ "$INSTALLED" = yes ]; then echo wasm32-unknown-unknown; fi
''',
                'cargo': '''#!/bin/sh
printf 'cargo %s\\n' "$*" >> "$TEST_LOG"
case " $* " in *' --target wasm32-unknown-unknown '*)
  case "$CARGO_TARGET_DIR" in /*) dest="$CARGO_TARGET_DIR" ;; *) dest="$PWD/$CARGO_TARGET_DIR" ;; esac
  mkdir -p "$dest/wasm32-unknown-unknown/release"
  printf correct-build > "$dest/wasm32-unknown-unknown/release/serein_core.wasm" ;;
esac
''',
                'node': '#!/bin/sh\nexit 0\n',
                'python3': '#!/bin/sh\nexit 0\n',
                'git': '#!/bin/sh\nexit 0\n',
            }
            for name, body in commands.items():
                executable = bin_dir / name
                executable.write_text(body)
                executable.chmod(0o755)
            target_dir = str(root / 'absolute-target') if target == 'absolute' else 'relative-target'
            env = {**os.environ, 'PATH': str(bin_dir) + os.pathsep + os.environ['PATH'],
                   'CARGO_TARGET_DIR': target_dir, 'TEST_LOG': str(log), 'INSTALLED': 'yes' if installed else 'no'}
            result = subprocess.run(['bash', str(script)], cwd=root, env=env,
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((root / 'frontend/web/serein_core.wasm').read_bytes(), b'correct-build')
            lines = log.read_text()
            self.assertEqual('rustup target add ' in lines, not installed)
            self.assertIn('--locked --release --target wasm32-unknown-unknown', lines)

    def test_relative_target_dir_and_installed_target(self):
        self.run_fixture('relative', True)

    def test_absolute_target_dir_and_missing_target(self):
        self.run_fixture('absolute', False)

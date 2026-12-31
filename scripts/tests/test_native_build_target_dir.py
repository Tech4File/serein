"""Exercise native packaging against a fake NDK and Cargo without rebuilding Rust."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NativeBuildTargetDirTest(unittest.TestCase):
    def test_android_packs_from_custom_cargo_target_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            project = base / 'project'
            (project / 'scripts').mkdir(parents=True)
            shutil.copy(ROOT / 'scripts/build_native_core.sh', project / 'scripts')
            include = project / 'crates/serein-core/include'
            include.mkdir(parents=True)
            (include / 'serein_core.h').write_text('header')
            bin_dir = base / 'bin'
            bin_dir.mkdir()
            rustup = bin_dir / 'rustup'
            rustup.write_text('#!/bin/sh\nprintf "%s\\n" aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android\n')
            cargo = bin_dir / 'cargo'
            cargo.write_text('''#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = --target ]; then shift; target="$1"; break; fi
  shift
done
mkdir -p "$CARGO_TARGET_DIR/$target/release"
printf 'fresh:%s' "$target" > "$CARGO_TARGET_DIR/$target/release/libserein_call_client.a"
''')
            for tool in (rustup, cargo):
                tool.chmod(0o755)
            ndk_bin = base / 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin'
            ndk_bin.mkdir(parents=True)
            for name in ('aarch64-linux-android28-clang', 'armv7a-linux-androideabi28-clang',
                         'i686-linux-android28-clang', 'x86_64-linux-android28-clang',
                         'llvm-ar', 'llvm-ranlib'):
                item = ndk_bin / name
                item.write_text('#!/bin/sh\nexit 0\n')
                item.chmod(0o755)
            # Plant stale outputs at the default location: they must never be packaged.
            default = project / 'target/aarch64-linux-android/release'
            default.mkdir(parents=True)
            (default / 'libserein_call_client.a').write_text('stale')
            env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}',
                       ANDROID_NDK_HOME=str(base / 'ndk'), CARGO_TARGET_DIR='custom-target')
            subprocess.run(['bash', str(project / 'scripts/build_native_core.sh'), 'android'],
                           cwd=base, env=env, check=True, capture_output=True, text=True)
            for abi, target in [('arm64-v8a', 'aarch64-linux-android'),
                                ('armeabi-v7a', 'armv7-linux-androideabi'),
                                ('x86', 'i686-linux-android'), ('x86_64', 'x86_64-linux-android')]:
                archive = project / 'target/native-core/android' / abi / 'libserein_core.a'
                self.assertEqual(archive.read_text(), 'fresh:' + target)


if __name__ == '__main__':
    unittest.main()

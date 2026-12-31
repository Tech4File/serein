#!/usr/bin/env python3
"""Create (or verify) the canonical Serein source ZIP.

Every entry carries its real modification time, and the archive embeds
``ARCHIVE_MANIFEST.json`` so a build can be identified from the file alone instead of by
guessing from timestamps. ``--verify`` re-checks an existing archive against this working tree.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_COMPONENTS = {
    ".arena", ".build", ".cache", ".cxx", ".dSYM", ".git", ".gradle", ".idea", ".local",
    ".mypy_cache", ".next", ".nox", ".npm", ".nuxt", ".output", ".parcel-cache",
    ".playwright-cli", ".pytest_cache", ".ruff_cache", ".svelte-kit", ".swiftpm", ".tox",
    ".turbo", ".venv", ".vite", ".xcarchive", "Carthage", "DerivedData", "Pods",
    "__pycache__", "build", "coverage", "dist", "node_modules", "out", "target", "plans",
    "xcuserdata", ".aws", ".azure", ".docker", ".ssh",
}
PRIVATE_ROOT_PATHS = {"docs", "plans", "AUDIT-call-system.md", "callsystem.txt"}
EXCLUDED_NAMES = {
    ".netrc", ".git-credentials", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "id_ecdsa",
    # Written next to the archive to describe it; archiving it would make it describe itself.
    "ARCHIVE_STAMP.txt",
}
EXCLUDED_SUFFIXES = {
    ".a", ".aab", ".apk", ".bak", ".cer", ".class", ".crt", ".db", ".der", ".dylib",
    ".ipa", ".jks", ".keystore", ".log", ".mobileprovision", ".o", ".orig", ".p12",
    ".pfx", ".pem", ".pyc", ".key", ".sqlite", ".sqlite3", ".realm", ".so", ".swp",
    ".tar", ".tmp", ".zip",
}


def included(path: Path, output: Path) -> bool:
    try:
        relative = path.relative_to(ROOT)
    except ValueError:
        return False
    if path == output or path.is_symlink() or not path.is_file():
        return False
    if relative.parts and relative.parts[0] in PRIVATE_ROOT_PATHS:
        return False
    # The ZIP writes its own fresh manifest. A previously extracted root
    # manifest is a GitHub source artifact, not a second ZIP entry.
    if relative.as_posix() == "ARCHIVE_MANIFEST.json":
        return False
    if any(part in EXCLUDED_COMPONENTS for part in relative.parts):
        return False
    if path.suffix.lower() in EXCLUDED_SUFFIXES:
        return False
    if relative.name in EXCLUDED_NAMES:
        return False
    if relative.name == ".env" or (relative.name.startswith(".env.") and relative.name != ".env.example"):
        return False
    if relative.name == ".DS_Store":
        return False
    return True


def source_files():
    """Walk only potentially includable paths; never descend into build or private trees.

    Filtering with included() remains authoritative. Pruning prevents Cargo targets and
    generated SDK trees from making archive verification scale with build output size.
    Directory symlinks are not followed, matching pathlib's recursive glob behavior.
    """
    for directory, subdirs, names in os.walk(ROOT, followlinks=False):
        parent = Path(directory)
        at_root = parent == ROOT
        subdirs[:] = [name for name in subdirs
                      if name not in EXCLUDED_COMPONENTS
                      and not (at_root and name in PRIVATE_ROOT_PATHS)
                      and not (parent / name).is_symlink()]
        for name in names:
            yield parent / name


def markdown_files():
    return (path for path in source_files() if path.name.endswith('.md'))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", help="ZIP path (default: repository-root/serein-source.zip)")
    parser.add_argument("--verify", action="store_true", help="verify an existing archive instead of building")
    parser.add_argument("--stamp", action="store_true", help="print the build stamp of an existing archive")
    parser.add_argument("--check", action="store_true",
                        help="cheap staleness test: exit 0 when the archive matches this tree, 3 when stale")
    parser.add_argument("--write-stamp", action="store_true",
                        help="write ARCHIVE_STAMP.txt beside the archive (combine with --stamp after a build)")
    args = parser.parse_args()

    output = Path(args.output).expanduser() if args.output else ROOT / "serein-source.zip"
    if not output.is_absolute():
        output = (Path.cwd() / output).resolve()
    else:
        output = output.resolve()
    if args.check:
        return check(output)
    if args.stamp and args.write_stamp:
        return write_stamp_file(output)
    if args.stamp:
        return stamp(output)
    if args.verify:
        return verify(output)
    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        listed = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            check=True, capture_output=True,
        ).stdout.split(b"\0")
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Could not list repository source files: {error}", file=sys.stderr)
        return 2

    candidates = {ROOT / os.fsdecode(item) for item in listed if item}
    # The WASM runtime is generated and ignored by Git, but the static web app
    # cannot run the shared Rust core without this matching deployable asset.
    wasm_runtime = ROOT / "frontend/web/serein_core.wasm"
    if wasm_runtime.is_file():
        candidates.add(wasm_runtime)
    # Markdown is broadly Git-ignored. Collect it explicitly; included() still
    # excludes private notes and anything else outside the archive policy.
    candidates.update(markdown_files())
    files = sorted(path for path in candidates if included(path, output))
    if not files:
        print("No source files found; refusing to create an empty archive.", file=sys.stderr)
        return 2

    archive_root = ROOT.name
    entries = {}
    payload = {}
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        data = path.read_bytes()
        payload[relative] = data
        entries[relative] = hashlib.sha256(data).hexdigest()

    rebuilt = ROOT / "VERSION"
    version = rebuilt.read_text(encoding="utf-8").strip() if rebuilt.is_file() else "unknown"
    source_sha256 = source_digest(entries)
    built_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    newest = max((path_mtime(ROOT / relative) for relative in entries), default=(1980, 1, 1, 0, 0, 0))
    manifest = {
        "project": "serein",
        "version": version,
        # A build is identified by these three values, not by its timestamp or file name: two
        # people holding different archives can compare one line and know if they match.
        "build_id": hashlib.sha256(f"{version}:{source_sha256}:{built_at}".encode("utf-8")).hexdigest()[:12],
        "built_at": built_at,
        "newest_source_mtime": "%04d-%02d-%02dT%02d:%02d:%02dZ" % newest,
        "git_head": git_head(),
        "generated_by": "scripts/create_source_archive.py",
        "entry_count": len(entries),
        "total_bytes": sum(len(data) for data in payload.values()),
        "source_sha256": source_sha256,
        "excluded": ["private local agent directories (memory, reports)", "secrets, local DB/data, build outputs, caches, nested ZIPs"],
        "note": "Timestamps are the real file modification times; verify with --verify or print this line with --stamp.",
    }

    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=8) as archive:
        for relative, data in payload.items():
            archive.writestr(_entry(archive_root, relative, path_mtime(ROOT / relative)), data,
                             compress_type=zipfile.ZIP_DEFLATED, compresslevel=8)
        archive.writestr(
            _entry(archive_root, "ARCHIVE_MANIFEST.json", time.localtime()[:6]),
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            compress_type=zipfile.ZIP_DEFLATED, compresslevel=8,
        )

    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
        omitted_docs = [path.relative_to(ROOT).as_posix() for path in markdown_files()
                        if included(path, output) and f"{archive_root}/{path.relative_to(ROOT).as_posix()}" not in names]
    if omitted_docs:
        output.unlink(missing_ok=True)
        print(f"Archive safety check failed; Markdown files were omitted: {omitted_docs}", file=sys.stderr)
        return 2
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    size = output.stat().st_size
    print(f"Created {output} with {len(files) + 1} entries ({len(files)} source files + ARCHIVE_MANIFEST.json),")
    print(f"  version {version}, {size} bytes, sha256 {digest}")
    print(f"  source_sha256 {manifest['source_sha256']}")
    print(stamp_line(manifest, digest))
    return 0


def git_head() -> str:
    """Current commit, when this tree is a checkout. Never fatal: a source snapshot has none."""
    try:
        completed = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                   check=True, capture_output=True, text=True)
        return completed.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def stamp_line(manifest: dict, archive_sha256: str) -> str:
    """One line that identifies a build. Paste it into a report or compare it with yours."""
    return ("BUILD-STAMP: version={version} build_id={build_id} built_at={built_at} "
            "entries={entry_count} zip_sha256={archive} source_sha256={source}").format(
        version=manifest.get("version"),
        build_id=manifest.get("build_id"),
        built_at=manifest.get("built_at"),
        entry_count=manifest.get("entry_count", 0) + 1,
        archive=archive_sha256,
        source=manifest.get("source_sha256"),
    )


def stamp(archive_path: Path) -> int:
    """Print the stamp of an existing archive without rebuilding it."""
    if not archive_path.is_file():
        print(f"Archive not found: {archive_path}", file=sys.stderr)
        return 2
    with zipfile.ZipFile(archive_path) as archive:
        name = f"{ROOT.name}/ARCHIVE_MANIFEST.json"
        if name not in archive.namelist():
            print(f"{archive_path} has no ARCHIVE_MANIFEST.json; rebuild it.", file=sys.stderr)
            return 1
        manifest = json.loads(archive.read(name))
    print(stamp_line(manifest, hashlib.sha256(archive_path.read_bytes()).hexdigest()))
    return 0


def check(archive_path: Path) -> int:
    """Is the archive current with this tree? One line, exit 0 current / 3 stale / 2 missing.

    Separate from ``--verify``: this is the cheap answer to "did anything change since the last
    build", the question that actually gets asked. ``--verify`` still exists for the full check.
    """
    if not archive_path.is_file():
        print(f"MISSING: no archive at {archive_path}", file=sys.stderr)
        return 2
    manifest = read_manifest(archive_path)
    if manifest is None:
        print(f"BROKEN: {archive_path} has no readable ARCHIVE_MANIFEST.json; rebuild it.",
              file=sys.stderr)
        return 2
    current = tree_digest(archive_path)
    recorded = manifest.get("source_sha256")
    stamp = stamp_line(manifest, hashlib.sha256(archive_path.read_bytes()).hexdigest())
    if current == recorded:
        print(f"CURRENT: {archive_path.name} matches this working tree.")
        print(f"  {stamp}")
        return 0
    print(f"STALE: {archive_path.name} does not match this working tree.")
    print(f"  archived source_sha256 {recorded}")
    print(f"  current  source_sha256 {current}")
    print(f"  archived version {manifest.get('version')} built {manifest.get('built_at')}; "
          f"tree VERSION is {read_version()}")
    print("  Rebuild before hand-off: python3 scripts/create_source_archive.py")
    return 3


def read_version() -> str:
    version = ROOT / "VERSION"
    return version.read_text(encoding="utf-8").strip() if version.is_file() else "unknown"


def write_stamp_file(archive_path: Path) -> int:
    """Write ARCHIVE_STAMP.txt beside the archive: a human-readable staleness self-check.

    The ZIP's own timestamp only moves when the ZIP is rebuilt, and the ZIP is rebuilt last, so
    between batches it always looks older than the tree. This file removes the guesswork: it
    states what is *inside* the archive, what the newest file in it is, and how to test staleness.
    It is excluded from the archive by name.
    """
    manifest = read_manifest(archive_path)
    if manifest is None:
        print(f"Cannot stamp {archive_path}: no readable ARCHIVE_MANIFEST.json.", file=sys.stderr)
        return 2
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    newest = newest_source(archive_path)
    entries = manifest.get("entry_count", 0) + 1
    written = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    body = f"""SEREIN SOURCE ARCHIVE - STALENESS SELF-CHECK
=============================================
This file describes {archive_path.name} in this folder. It is written last, after the ZIP is
rebuilt and verified, and it is excluded from the archive itself.

STAMP-CHECK: version={manifest.get('version')} entries={entries} newest_source={newest} source_sha256={manifest.get('source_sha256')}

version         {manifest.get('version')}
build_id        {manifest.get('build_id')}
built_at        {manifest.get('built_at')}   (when the ZIP was written)
newest_source   {newest}   (newest file modification time INSIDE the ZIP)
entries         {entries}   ({manifest.get('entry_count')} source files + ARCHIVE_MANIFEST.json)
size_bytes      {archive_path.stat().st_size}
zip_sha256      {digest}
source_sha256   {manifest.get('source_sha256')}
stamp_written   {written}

WHY THE ZIP'S OWN TIMESTAMP LOOKS OLD
-------------------------------------
The archive is rebuilt at the very end of a change batch, on purpose: a ZIP written mid-batch
would be a half-finished snapshot. So every file edited since the last hand-off is newer than the
ZIP, and the file's timestamp cannot answer "is this current?". The line above can.

IS THIS ARCHIVE CURRENT?  (no unpacking, no build)
-------------------------------------------------
    python3 scripts/create_source_archive.py --check
        CURRENT  -> the archive's contents match this working tree
        STALE    -> something was edited after this ZIP was built; rebuild before hand-off

FULL CHECK (CRC, every path, every content hash, version, exclusions, single root)
    python3 scripts/create_source_archive.py --verify

REBUILD (in place, this folder, one canonical archive)
    python3 scripts/create_source_archive.py
    python3 scripts/create_source_archive.py --verify
    python3 scripts/create_source_archive.py --stamp --write-stamp
"""
    stamp_path = archive_path.with_name("ARCHIVE_STAMP.txt")
    stamp_path.write_text(body, encoding="utf-8")
    print(f"Wrote {stamp_path} ({len(body)} bytes) for {archive_path.name}")
    print(f"  newest_source {newest}, entries {entries}")
    return 0


def path_mtime(path: Path):
    """Real modification time, clamped to the ZIP format's range and resolution.

    ZIP stores an even number of seconds, so an odd one would be floored when written and the
    manifest would then claim a time the archive cannot represent. Round here instead, and the
    recorded time and the stored time agree exactly.
    """
    stamp = time.localtime(path.stat().st_mtime)
    if stamp[0] < 1980:
        return (1980, 1, 1, 0, 0, 0)
    if stamp[0] > 2107:
        return (2107, 12, 31, 23, 59, 58)
    return (stamp[0], stamp[1], stamp[2], stamp[3], stamp[4], stamp[5] - stamp[5] % 2)


def _entry(root: str, relative: str, date_time) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(f"{root}/{relative}", date_time)
    info.compress_type = zipfile.ZIP_DEFLATED
    source_path = ROOT / relative
    is_exec = relative.endswith(".sh") or (
        source_path.is_file() and bool(source_path.stat().st_mode & 0o111)
    )
    mode = 0o755 if is_exec else 0o644
    info.external_attr = (0o100000 | mode) << 16
    return info


def tree_digest(output: Path) -> str:
    """Digest of what a build of the current tree would contain, without writing a ZIP."""
    entries = {}
    for path in sorted(source_files()):
        if path.is_file() and included(path, output):
            entries[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return source_digest(entries)


def read_manifest(archive_path: Path):
    """The ARCHIVE_MANIFEST.json of an existing archive, or None."""
    try:
        with zipfile.ZipFile(archive_path) as archive:
            return json.loads(archive.read(f"{ROOT.name}/ARCHIVE_MANIFEST.json"))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return None


def newest_source(archive_path: Path) -> str:
    """Newest source file mtime recorded in the archive: the instant the ZIP's contents end."""
    with zipfile.ZipFile(archive_path) as archive:
        stamps = [info.date_time for info in archive.infolist()
                  if not info.filename.endswith("ARCHIVE_MANIFEST.json")]
    if not stamps:
        return "unknown"
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % max(stamps)


def source_digest(entries: dict) -> str:
    """Stable fingerprint of the source tree: path and content hash, sorted."""
    lines = [f"{path} {digest}" for path, digest in sorted(entries.items())]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def verify(archive_path: Path) -> int:
    """Check an existing archive against this working tree. Returns 0 only when it matches."""
    if not archive_path.is_file():
        print(f"Archive not found: {archive_path}", file=sys.stderr)
        return 2
    problems = []
    with zipfile.ZipFile(archive_path) as archive:
        broken = archive.testzip()
        if broken:
            problems.append(f"CRC failure in {broken}")
        names = archive.namelist()
        roots = {name.split("/", 1)[0] for name in names}
        if roots != {ROOT.name}:
            problems.append(f"archive root is {sorted(roots)}, expected {ROOT.name}")
        if f"{ROOT.name}/ARCHIVE_MANIFEST.json" not in names:
            problems.append("ARCHIVE_MANIFEST.json is missing")
            manifest = {}
        else:
            manifest = json.loads(archive.read(f"{ROOT.name}/ARCHIVE_MANIFEST.json"))
        for name in names:
            relative = name.split("/", 1)[1] if "/" in name else ""
            if relative == "ARCHIVE_MANIFEST.json":
                continue
            if not included(ROOT / relative, archive_path):
                problems.append(f"excluded or missing path: {name}")
                continue
            disk = ROOT / relative
            if not disk.is_file():
                problems.append(f"archived file no longer in the tree: {name}")
                continue
            if disk.read_bytes() != archive.read(name):
                problems.append(f"content differs from the tree: {name}")
        on_disk = {}
        for path in source_files():
            if not path.is_file() or path == archive_path:
                continue
            if included(path, archive_path):
                on_disk[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        if manifest.get("source_sha256") and manifest["source_sha256"] != source_digest(on_disk):
            missing = sorted(set(on_disk) - {name.split("/", 1)[1] for name in names if "/" in name})
            if missing:
                problems.append(f"archive is stale relative to the tree; not archived: {missing[:5]}")
            elif not any(problem.startswith("content differs") for problem in problems):
                problems.append("archive is stale relative to the tree")
    if problems:
        print(f"Verification FAILED for {archive_path}:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(f"Verified {archive_path}: {len(names)} entries, version {manifest.get('version')}, "
          f"source_sha256 {manifest.get('source_sha256')}, contents match this working tree.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Validate version mirrors and release-tag consistency without modifying files."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
match = re.fullmatch(
    r"(?P<base>(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))"
    r"(?:-(?P<pre>(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    version,
)
if not match:
    sys.exit(f"VERSION is not valid SemVer: {version!r}")
base_version = match.group("base")
is_prerelease = match.group("pre") is not None

workspace_manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
workspace_version = workspace_manifest.get("workspace", {}).get("package", {}).get("version")
if workspace_version != version:
    sys.exit(f"Cargo.toml workspace.package.version={workspace_version!r}; expected VERSION={version!r}; run scripts/sync_versions.py")
product_manifests = (
    "backend/Cargo.toml",
    "crates/serein-core/Cargo.toml",
    "crates/serein-moq-engine/Cargo.toml",
    "crates/serein-quic-core/Cargo.toml",
    "crates/serein-quic-transport/Cargo.toml",
)
for relpath in product_manifests:
    manifest = tomllib.loads((ROOT / relpath).read_text(encoding="utf-8"))
    package_version = manifest.get("package", {}).get("version")
    if not isinstance(package_version, dict) or package_version.get("workspace") is not True:
        sys.exit(f"{relpath}: package version must inherit the central Cargo workspace version")
lock_path = ROOT / "Cargo.lock"
if lock_path.exists():
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    for package_name in ("serein-api", "serein-core", "serein-moq-engine", "serein-quic-core", "serein-quic-transport"):
        versions = [p["version"] for p in lock.get("package", []) if p.get("name") == package_name]
        if versions != [version]:
            sys.exit(f"Cargo.lock {package_name} version must match VERSION={version!r}; run scripts/sync_versions.py")
# The Web call companion's installed identity. A native-host manifest may only name one
# extension origin, so the extension ID must be a property of the product (derived from the
# committed public key) rather than of whatever directory the extension was loaded from.
extension_manifest_path = ROOT / "apps/web-call-companion/manifest.json"
extension_record_path = ROOT / "apps/web-call-companion/extension-identity.json"
extension_manifest = json.loads(extension_manifest_path.read_text(encoding="utf-8"))
extension_record = json.loads(extension_record_path.read_text(encoding="utf-8"))
if extension_manifest.get("manifest_version") != 3:
    sys.exit(f"apps/web-call-companion/manifest.json manifest_version={extension_manifest.get('manifest_version')!r}; expected 3")
extension_key = extension_manifest.get("key")
if not isinstance(extension_key, str) or not extension_key:
    sys.exit("apps/web-call-companion/manifest.json has no committed public key; run scripts/sync_extension_identity.py")
if extension_key != extension_record.get("spki_der_b64"):
    sys.exit("apps/web-call-companion manifest key does not match extension-identity.json; run scripts/sync_extension_identity.py")
derived_extension_id = "".join(
    "abcdefghijklmnop"[nibble]
    for byte in hashlib.sha256(base64.b64decode(extension_key + "=" * (-len(extension_key) % 4))).digest()[:16]
    for nibble in (byte >> 4, byte & 0x0F)
)
if derived_extension_id != extension_record.get("chrome_extension_id"):
    sys.exit(
        "the committed extension key derives ID "
        f"{derived_extension_id}, but extension-identity.json records {extension_record.get('chrome_extension_id')!r}"
    )
if extension_manifest.get("browser_specific_settings", {}).get("gecko", {}).get("id") != extension_record.get("firefox_extension_id"):
    sys.exit("the extension's Firefox ID does not match extension-identity.json")

web_config = (ROOT / "frontend/web/config.js").read_text(encoding="utf-8")
web_version = re.search(r"version\s*:\s*[\"']([^\"']+)[\"']", web_config)
if not web_version or web_version.group(1) != version:
    sys.exit(f"frontend/web/config.js version must match VERSION={version!r}")
for html_name in ("frontend/web/index.html", "frontend/web/selftest.html"):
    web_html = (ROOT / html_name).read_text(encoding="utf-8")
    asset_refs = re.findall(
        r'(?:href|src)=["\'](?!https?://|//)([^"\'?#]+\.(?:css|js))(?:\?([^"\']*))?["\']',
        web_html,
        re.IGNORECASE,
    )
    if not asset_refs or any(query != f"v={version}" for _, query in asset_refs):
        sys.exit(f"{html_name} local CSS/JavaScript assets must use ?v={version}")

core_src = (ROOT / "crates/serein-core/src/lib.rs").read_text(encoding="utf-8")
if 'concat!(env!("CARGO_PKG_VERSION"), "\\0")' not in core_src:
    sys.exit("Shared core C ABI version must be derived from CARGO_PKG_VERSION, not hard-coded")

android = (ROOT / "apps/android/app/build.gradle").read_text(encoding="utf-8")
if "file('../../../VERSION').text.trim()" not in android or "versionName repoVersion" not in android:
    sys.exit("Android versionName must be sourced from the root VERSION file")
if not re.search(r"\bminSdk\s+28\b", android):
    sys.exit("Android minimum API floor drifted from API 28")

ios_project = (ROOT / "apps/ios/SereinChat.xcodeproj/project.pbxproj").read_text(encoding="utf-8")
marketing_versions = re.findall(r"MARKETING_VERSION\s*=\s*([^;]+);", ios_project)
if not marketing_versions or any(v.strip() != base_version for v in marketing_versions):
    sys.exit(
        "iOS project MARKETING_VERSION must match the numeric X.Y.Z part of VERSION "
        f"({base_version}); found {marketing_versions!r}"
    )
ios_whats_new_versions = re.findall(r"INFOPLIST_KEY_SereinVersion\s*=\s*[\"']?([^;\"']+)", ios_project)
if not ios_whats_new_versions or any(v.strip() != version for v in ios_whats_new_versions):
    sys.exit(f"iOS What's New version must match VERSION={version!r}; found {ios_whats_new_versions!r}")
ios_build_numbers = re.findall(r"CURRENT_PROJECT_VERSION\s*=\s*([^;]+);", ios_project)
if not ios_build_numbers or len(set(v.strip() for v in ios_build_numbers)) != 1:
    sys.exit(f"iOS Debug/Release build numbers must be present and match; found {ios_build_numbers!r}")
ios_floors = re.findall(r"IPHONEOS_DEPLOYMENT_TARGET\s*=\s*([^;]+);", ios_project)
if not ios_floors or any(v.strip() != "15.0" for v in ios_floors):
    sys.exit(f"iOS deployment target must remain 15.0; found {ios_floors!r}")

ref = os.environ.get("GITHUB_REF", "")
if ref.startswith("refs/tags/") and not ref.startswith("refs/tags/v"):
    sys.exit(f"Release tags must use the vX.Y.Z form; received {ref!r}")
if ref.startswith("refs/tags/v"):
    if is_prerelease or "+" in version:
        sys.exit(f"Release tags are stable-only; VERSION is {version!r}")
    if ref != f"refs/tags/v{version}":
        sys.exit(f"Pushed tag {ref!r} does not exactly match stable VERSION v{version}")
    tags = subprocess.run(
        ["git", "tag", "--list", "v[0-9]*"],
        check=True,
        capture_output=True,
        text=True,
        cwd=ROOT,
    ).stdout.splitlines()
    stable = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
    prior_versions = []
    for tag in tags:
        tag_match = stable.fullmatch(tag)
        if tag != ref.removeprefix("refs/tags/") and tag_match:
            prior_versions.append(tuple(map(int, tag_match.groups())))
    current_version = tuple(map(int, base_version.split(".")))
    if prior_versions and current_version <= max(prior_versions):
        sys.exit(
            f"Release VERSION {version} must be greater than the highest existing stable tag "
            f"{max(prior_versions)}"
        )

print(
    f"Version check passed: {version}; Cargo, web, extension, Android, and iOS version metadata are aligned; "
    "platform floors are Android API 28 / iOS 15.0."
)
if ref.startswith("refs/tags/"):
    print(f"Release tag check passed: {ref}")

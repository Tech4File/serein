#!/usr/bin/env python3
"""Maintain the Web call companion's committed extension identity.

Chromium installs an unpacked extension under an ID derived from the *directory it was loaded
from* unless the manifest carries a `key`. That made the native-host registration
(`--install-host chrome <id>`) machine-specific: the ID a developer copied from their own
browser was wrong on every other machine, and the host manifest may only name one origin.

Committing a public key in `apps/web-call-companion/manifest.json` fixes the ID to the
product instead of the folder. **Only the public key is committed.** The matching private key
is *not* in this repository and is not needed for development or unpacked installs; it is
needed only to sign a distributable `.crx`. Losing it is not a security event — it costs the
ability to sign an update that keeps the same ID, which means republishing under a new ID.

Usage:
    scripts/sync_extension_identity.py            # write/refresh the key + report the ID
    scripts/sync_extension_identity.py --check    # fail if the manifest key or ID drifted
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

try:  # pragma: no cover
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:  # pragma: no cover
    sys.exit("this script needs the 'cryptography' package (pip install cryptography)")

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "apps" / "web-call-companion" / "manifest.json"
IDENTITY = ROOT / "apps" / "web-call-companion" / "extension-identity.json"

# Published, non-secret seed. It fixes the extension identity on purpose: changing it changes
# the installed ID of every Serein call companion in the world.
KEY_SEED = b"serein-web-call-companion-extension-identity-v1"
DOMAIN = "serein/web-call-companion-extension-identity/v1"


def spki_der() -> bytes:
    order = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    digest = hashlib.sha256(b"serein-fixture/v1:" + KEY_SEED).digest()
    scalar = int.from_bytes(digest, "big") % (order - 1) + 1
    key = ec.derive_private_key(scalar, ec.SECP256R1())
    return key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def extension_id(spki: bytes) -> str:
    """Chromium's derivation: SHA-256(SPKI) -> first 16 bytes -> nibbles mapped to a..p."""
    digest = hashlib.sha256(spki).digest()[:16]
    return "".join("abcdefghijklmnop"[nibble] for byte in digest for nibble in (byte >> 4, byte & 0x0F))


def manifest_key(spki: bytes) -> str:
    return base64.b64encode(spki).decode().rstrip("=")


def expected() -> dict:
    spki = spki_der()
    return {
        "note": (
            "Committed PUBLIC key for the Serein Web call companion. It fixes the unpacked "
            "extension ID so the native-host manifest can name a stable origin. The private "
            "key is not in this repository; see scripts/sync_extension_identity.py."
        ),
        "domain": DOMAIN,
        "seed_sha256": hashlib.sha256(KEY_SEED).hexdigest(),
        "spki_der_b64": manifest_key(spki),
        "chrome_extension_id": extension_id(spki),
        "firefox_extension_id": "serein-call-companion@serein.invalid",
        "native_host_name": "com.serein.call_companion",
    }


def read_manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def write_manifest(manifest: dict) -> None:
    ordered = {}
    for field in ("manifest_version", "name", "version", "description", "key", "permissions",
                  "optional_host_permissions", "background", "action", "browser_specific_settings"):
        if field in manifest:
            ordered[field] = manifest[field]
    for field, value in manifest.items():
        ordered.setdefault(field, value)
    MANIFEST.write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify without writing")
    args = parser.parse_args()
    record = expected()
    manifest = read_manifest()
    if args.check:
        problems = []
        if manifest.get("key") != record["spki_der_b64"]:
            problems.append("apps/web-call-companion/manifest.json key does not match the committed identity")
        if not IDENTITY.exists() or json.loads(IDENTITY.read_text(encoding="utf-8")) != record:
            problems.append(f"{IDENTITY.relative_to(ROOT)} is stale; run scripts/sync_extension_identity.py")
        if problems:
            for problem in problems:
                print(f"STALE: {problem}", file=sys.stderr)
            return 1
        print(f"CURRENT: extension ID {record['chrome_extension_id']}")
        return 0
    manifest["key"] = record["spki_der_b64"]
    write_manifest(manifest)
    IDENTITY.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"extension ID {record['chrome_extension_id']}")
    print(f"wrote {MANIFEST.relative_to(ROOT)} and {IDENTITY.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

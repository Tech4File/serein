#!/usr/bin/env python3
"""Generate deterministic, *non-secret* Serein server-identity fixtures for tests.

The Web call bridge refuses to carry a session whose server identity the page cannot
reconcile with its own pin store. Testing that refusal needs real certificates, real
recovery signatures and real pins — not hand-written bytes — so this script issues them
from fixed, published seeds.

**These keys are test vectors.** They are derived from public seeds below, they sign
nothing but fixtures, and they must never be used to serve a hub. The provisioning tool
for a real deployment is `generate_server_identity` (random, offline recovery key).

Usage:
    scripts/generate_server_identity_fixture.py            # rewrite the committed vector
    scripts/generate_server_identity_fixture.py --check    # exit 1 if the vector is stale
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

try:  # pragma: no cover - exercised only when the dependency is missing
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:  # pragma: no cover
    sys.exit("this fixture generator needs the 'cryptography' package (pip install cryptography)")

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "frontend/web/tests/fixtures/server-identity-vectors.json"

DOCUMENT_DOMAIN = b"Serein/server-identity-certificate/v1\0"
CERTIFICATE_MAGIC = b"SRID"
PIN_MAGIC = b"SRIP"
VERSION = 1
PUBKEY_LEN = 65

# Published, non-secret seeds. Changing one changes every fixture and every test that
# pins these values, which is exactly the intent: drift must be deliberate.
SEEDS = {
    "server_id": b"serein-test-server-id-0001",
    "recovery": b"serein-test-recovery-key-0001",
    "identity_generation_1": b"serein-test-identity-key-0001",
    "identity_generation_2": b"serein-test-identity-key-0002",
    "alien_recovery": b"serein-test-recovery-key-alien",
    "alien_server_id": b"serein-test-server-id-0002",
}


def scalar(seed: bytes) -> int:
    """Deterministic, range-checked private scalar (1 <= d < n)."""
    order = ec.SECP256R1().key_size and int(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
    )
    digest = hashlib.sha256(b"serein-fixture/v1:" + seed).digest()
    candidate = int.from_bytes(digest, "big") % (order - 1) + 1
    return candidate


def key_for(seed: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(scalar(seed), ec.SECP256R1())


def public_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    raw = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    assert len(raw) == PUBKEY_LEN
    return raw


def sign(key: ec.EllipticCurvePrivateKey, payload: bytes) -> bytes:
    # RFC 6979 deterministic ECDSA: the fixture bytes must be identical on every machine and
    # every run, or `--check` would fail for reasons that have nothing to do with drift.
    return key.sign(payload, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def certificate(
    server_id: bytes,
    generation: int,
    identity_public: bytes,
    recovery_key: ec.EllipticCurvePrivateKey,
    recovery_public: bytes,
) -> bytes:
    payload = (
        DOCUMENT_DOMAIN
        + server_id
        + generation.to_bytes(8, "big")
        + identity_public
        + recovery_public
    )
    signature = sign(recovery_key, payload)
    wire = (
        CERTIFICATE_MAGIC
        + bytes([VERSION])
        + server_id
        + generation.to_bytes(8, "big")
        + identity_public
        + recovery_public
        + bytes([len(signature)])
        + signature
    )
    assert len(signature) in range(64, 73), len(signature)
    return wire


def pinned_pin(certificate_wire: bytes) -> bytes:
    """The pin the shared core derives for a certificate.

    Not a cosmetic detail: `ServerIdentityPin` *is* 94 bytes of magic, version, server id,
    generation and recovery key, and `verify_update` adopts the certificate's generation
    into it. So the stored pin's generation follows the certificate, while rollback is
    still refused against it. Hard-coding generation 1 for every fixture would have
    produced vectors the real core rejects — exactly the kind of fixture that makes a
    test look green while the shipped path fails.
    """
    server_id = certificate_wire[5:21]
    generation = int.from_bytes(certificate_wire[21:29], "big")
    recovery_public = certificate_wire[94:159]
    return pin(server_id, generation, recovery_public)


def pin(server_id: bytes, generation: int, recovery_public: bytes) -> bytes:
    wire = PIN_MAGIC + bytes([VERSION]) + server_id + generation.to_bytes(8, "big") + recovery_public
    assert len(wire) == 94, len(wire)
    return wire


def build() -> dict:
    server_id = hashlib.sha256(SEEDS["server_id"]).digest()[:16]
    alien_server_id = hashlib.sha256(SEEDS["alien_server_id"]).digest()[:16]
    recovery_key = key_for(SEEDS["recovery"])
    recovery_public = public_bytes(recovery_key)
    alien_recovery_key = key_for(SEEDS["alien_recovery"])
    alien_recovery_public = public_bytes(alien_recovery_key)

    generation_1 = certificate(
        server_id, 1, public_bytes(key_for(SEEDS["identity_generation_1"])), recovery_key, recovery_public
    )
    generation_2 = certificate(
        server_id, 2, public_bytes(key_for(SEEDS["identity_generation_2"])), recovery_key, recovery_public
    )
    alien = certificate(
        alien_server_id,
        1,
        public_bytes(key_for(SEEDS["identity_generation_1"])),
        alien_recovery_key,
        alien_recovery_public,
    )

    def describe(name, wire, generation, owner_id) -> dict:
        return {
            "name": name,
            "certificate_b64": b64u(wire),
            "pin_b64": b64u(pinned_pin(wire)),
            "generation": generation,
            "server_id_hex": owner_id.hex(),
            "certificate_bytes": len(wire),
        }

    return {
        "note": (
            "Deterministic, NON-SECRET Serein server-identity fixtures. The private keys are "
            "derived from published seeds in scripts/generate_server_identity_fixture.py and "
            "must never be used to serve a hub. Regenerate with "
            "`python3 scripts/generate_server_identity_fixture.py`."
        ),
        "domain": DOCUMENT_DOMAIN.decode(),
        "recovery_public_b64": b64u(recovery_public),
        "foreign_recovery_public_b64": b64u(alien_recovery_public),
        "certificates": {
            item["name"]: item
            for item in (
                describe("generation_1", generation_1, 1, server_id),
                describe("generation_2", generation_2, 2, server_id),
                describe("alien_server", alien, 1, alien_server_id),
            )
        },
        "malformed": {
            # A pin for the right server and recovery key, but with a generation the page
            # never accepted, and the wrong magic: adoption must refuse both without
            # touching stored trust.
            "future_generation_pin_b64": b64u(pin(server_id, 9, recovery_public)),
            "wrong_magic_pin_b64": b64u(b"SRIX" + pin(server_id, 1, recovery_public)[4:]),
            "short_pin_b64": b64u(pin(server_id, 1, recovery_public)[:93]),
            "wrong_recovery_pin_b64": b64u(pin(server_id, 1, alien_recovery_public)),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the committed vector is current")
    parser.add_argument("--check-json", metavar="PATH", help="compare against this rendered copy instead")
    args = parser.parse_args()
    rendered = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    if args.check_json:
        # Used when the JSON serializer in another interpreter differs (it must not, but a
        # byte-level diff is a bad reason for a security-relevant fixture check to fail).
        try:
            committed = json.loads(Path(args.check_json).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"unreadable fixture: {error}", file=sys.stderr)
            return 1
        if committed != build():
            print(f"STALE: {args.check_json} does not match the generator; run it without --check", file=sys.stderr)
            return 1
        print(f"CURRENT: {args.check_json}")
        return 0
    if args.check:
        if not OUTPUT.exists():
            print(f"missing fixture {OUTPUT}", file=sys.stderr)
            return 1
        if OUTPUT.read_text(encoding="utf-8") != rendered:
            print(f"STALE: {OUTPUT} does not match the generator; run it without --check", file=sys.stderr)
            return 1
        print(f"CURRENT: {OUTPUT.relative_to(ROOT)}")
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)} ({len(rendered)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

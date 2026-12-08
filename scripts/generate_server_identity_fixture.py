#!/usr/bin/env python3
"""Generate deterministic, *non-secret* Serein server-identity fixtures for tests.

The Web call bridge refuses to carry a session whose server identity the page cannot
reconcile with its own pin store. Testing that refusal needs real certificates, real
recovery signatures and real pins — not hand-written bytes — so this script issues them
from fixed, published seeds using pure-stdlib NIST P-256 and RFC 6979 ECDSA-SHA256.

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
import hmac
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "frontend/web/tests/fixtures/server-identity-vectors.json"

DOCUMENT_DOMAIN = b"Serein/server-identity-certificate/v1\0"
CERTIFICATE_MAGIC = b"SRID"
PIN_MAGIC = b"SRIP"
VERSION = 1
PUBKEY_LEN = 65

# NIST P-256 (secp256r1) domain parameters (FIPS 186-4).
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_A = P256_P - 3
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)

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


def p256_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def p256_mul(k: int, point: tuple[int, int] = P256_G) -> tuple[int, int]:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k:
        if k & 1:
            result = p256_add(result, addend)
        addend = p256_add(addend, addend)
        k >>= 1
    assert result is not None
    return result


def scalar(seed: bytes) -> int:
    """Deterministic, range-checked private scalar (1 <= d < n)."""
    digest = hashlib.sha256(b"serein-fixture/v1:" + seed).digest()
    return int.from_bytes(digest, "big") % (P256_N - 1) + 1


def key_for(seed: bytes) -> int:
    return scalar(seed)


def public_bytes(private_scalar: int) -> bytes:
    x, y = p256_mul(private_scalar)
    raw = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    assert len(raw) == PUBKEY_LEN
    return raw


def _rfc6979_k(private_scalar: int, digest: bytes) -> int:
    x = private_scalar.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % P256_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < P256_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_int(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def sign(private_scalar: int, payload: bytes) -> bytes:
    # RFC 6979 deterministic ECDSA: the fixture bytes must be identical on every machine and
    # every run, with zero third-party packages required.
    digest = hashlib.sha256(payload).digest()
    z = int.from_bytes(digest, "big")
    k = _rfc6979_k(private_scalar, digest)
    rx, _ = p256_mul(k)
    r = rx % P256_N
    s = pow(k, -1, P256_N) * (z + r * private_scalar) % P256_N
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def verify_der_signature(public_point: bytes, signature: bytes, payload: bytes) -> bool:
    """Verify an ASN.1 DER ECDSA-P256-SHA256 signature against an uncompressed SEC1 point."""
    if len(public_point) != 65 or public_point[0] != 0x04:
        return False
    if len(signature) < 8 or signature[0] != 0x30 or signature[1] != len(signature) - 2:
        return False
    idx = 2
    if signature[idx] != 0x02:
        return False
    r_len = signature[idx + 1]
    r_bytes = signature[idx + 2 : idx + 2 + r_len]
    idx += 2 + r_len
    if idx + 2 > len(signature) or signature[idx] != 0x02:
        return False
    s_len = signature[idx + 1]
    s_bytes = signature[idx + 2 : idx + 2 + s_len]
    if idx + 2 + s_len != len(signature):
        return False
    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    qx = int.from_bytes(public_point[1:33], "big")
    qy = int.from_bytes(public_point[33:65], "big")
    z = int.from_bytes(hashlib.sha256(payload).digest(), "big")
    w = pow(s, -1, P256_N)
    u1 = z * w % P256_N
    u2 = r * w % P256_N
    point = p256_add(p256_mul(u1, P256_G), p256_mul(u2, (qx, qy)))
    if point is None:
        return False
    return point[0] % P256_N == r


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def certificate(
    server_id: bytes,
    generation: int,
    identity_public: bytes,
    recovery_key: int,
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
    """The pin the shared core derives for a certificate."""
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

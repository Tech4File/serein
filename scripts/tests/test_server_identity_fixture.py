"""The Web call bridge depends on a fixed, committed server-identity fixture set.

`frontend/web/tests/server-identity-adoption.test.cjs` proves that the page and the native
companion converge on one server identity by driving real certificates through the real
shared WASM core. Those certificates must stay stable — a regenerated fixture means every
`assert.equal` in that test silently changes meaning — and they must stay honest: derived
from published seeds, never from a key that could serve a hub.

This test fails if the vector file drifts from its generator, if the generator ever starts
holding real key material, or if the committed certificates stop being recovery-signed by
the recovery key their pin names.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GENERATOR = ROOT / "scripts" / "generate_server_identity_fixture.py"
VECTORS = ROOT / "frontend" / "web" / "tests" / "fixtures" / "server-identity-vectors.json"
CERTIFICATE_DOMAIN = b"Serein/server-identity-certificate/v1\0"


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class ServerIdentityFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))

    def test_the_committed_vector_matches_its_generator(self) -> None:
        # Compare structurally, then byte-wise. The structural check is the real assertion
        # (the JSON serializer is not part of the contract); the byte check is what keeps a
        # plain `python3 scripts/generate_server_identity_fixture.py --check` honest for a
        # human running the generator.
        structural = subprocess.run(
            [sys.executable, str(GENERATOR), "--check-json", str(VECTORS)],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(structural.returncode, 0, structural.stderr or structural.stdout)
        bytewise = subprocess.run(
            [sys.executable, str(GENERATOR), "--check"],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(bytewise.returncode, 0,
                         (bytewise.stderr or bytewise.stdout)
                         + "\n(if this is a serialization difference only, run the generator once and re-commit)")

    def test_the_generator_holds_no_secret_key_material(self) -> None:
        source = GENERATOR.read_text(encoding="utf-8")
        # Fixed seeds and an explicit warning are the whole point: a fixture generator that
        # could produce a serving key would be a key-management hazard.
        self.assertIn("must never be used to serve a hub", source)
        self.assertIn("SEEDS", source)
        for forbidden in ("-----BEGIN", "identity.cert", "identity-private.key", "SEREIN_SERVER_IDENTITY_DIR"):
            self.assertNotIn(forbidden, source, f"the fixture generator must not touch {forbidden}")

    def test_every_committed_certificate_is_recovery_signed_by_its_pin(self) -> None:
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        except ImportError:
            self.skipTest("cryptography is unavailable; the JS test still verifies structure")
        for name, entry in self.vectors["certificates"].items():
            with self.subTest(name=name):
                certificate = b64url_decode(entry["certificate_b64"])
                pin = b64url_decode(entry["pin_b64"])
                self.assertEqual(certificate[94:159], pin[29:], "the pin carries the certificate's recovery key")
                self.assertEqual(certificate[5:21], pin[5:21], "the pin names the same server")
                self.assertEqual(int.from_bytes(certificate[21:29], "big"), int.from_bytes(pin[21:29], "big"),
                                 "the pin records the generation it accepted")
                payload = (
                    CERTIFICATE_DOMAIN
                    + certificate[5:21]
                    + certificate[21:29]
                    + certificate[29:94]
                    + certificate[94:159]
                )
                signature = certificate[160:]
                self.assertEqual(certificate[159], len(signature), "the DER signature length is exact")
                self.assertIn(len(signature), range(64, 73), "ECDSA-P256 DER signatures are 70-72 bytes")
                public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), certificate[94:159])
                # cryptography expects DER; the fixture carries the raw r||s halves only when
                # the generator re-encoded them, so decode DER directly.
                public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))

    def test_the_fixtures_disagree_where_the_tests_need_disagreement(self) -> None:
        certificates = self.vectors["certificates"]
        self.assertNotEqual(certificates["generation_1"]["pin_b64"], certificates["generation_2"]["pin_b64"])
        self.assertNotEqual(certificates["generation_1"]["pin_b64"], certificates["alien_server"]["pin_b64"])
        self.assertEqual(len(b64url_decode(self.vectors["malformed"]["short_pin_b64"])), 93)
        self.assertTrue(b64url_decode(self.vectors["malformed"]["wrong_magic_pin_b64"]).startswith(b"SRIX"))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Provision two disposable QA accounts with real device keys for the live call E2E.

This is *test scaffolding*, not product code and not part of the source archive.

The Serein call control plane authorizes a call only between two verified accounts
whose devices each have a signing key, a layer-2 key and a live auth session. Those are
exactly the rows a real browser establishes through registration + device bootstrap, so
this script writes them directly into a throwaway database instead of driving a browser.

Keys are generated here (P-256), published only on the wire — the private halves go to
the E2E harness in memory, never to disk, never to the database, never to a log.

Usage: provision_two_accounts.py <db-url> <devcert-b64> <pin-b64> <proof-challenge-b64> <proof-sig-b64> <out.json>
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sys
import uuid

DB, DEVCERT, PIN, CHAL, SIG, OUT = sys.argv[1:7]
PASSWORD_HASH = None


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sql(statement: str) -> str:
    out = subprocess.run(["psql", DB, "-tAq", "-v", "ON_ERROR_STOP=1", "-c", statement],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"psql failed: {out.stderr.strip()}\n{statement}")
    return out.stdout.strip()


def openssl(*args: str) -> bytes:
    out = subprocess.run(["openssl", *args], capture_output=True, check=True)
    return out.stdout


def jwk_from_spki(spki_der: bytes) -> dict:
    """P-256 SubjectPublicKeyInfo -> JWK (x, y), which is what the API stores."""
    text = subprocess.run(
        ["openssl", "ec", "-pubin", "-inform", "DER", "-conv_form", "uncompressed", "-text", "-noout"],
        input=spki_der, capture_output=True, check=True).stdout.decode()
    hexbytes, capture = [], False
    for line in text.splitlines():
        if line.strip().startswith("pub:"):
            capture = True
            continue
        if capture:
            chunk = line.strip()
            if not re.fullmatch(r"(?:[0-9a-f]{2}:)*[0-9a-f]{1,2}:?", chunk):
                break
            hexbytes.append(chunk.replace(":", ""))
    raw = bytes.fromhex("".join(hexbytes))
    assert raw[0] == 4 and len(raw) == 65, f"unexpected EC point {len(raw)}"
    return {"kty": "EC", "crv": "P-256", "x": b64u(raw[1:33]), "y": b64u(raw[33:65]),
            "ext": True, "key_ops": ["verify"]}


def make_key(directory: str) -> dict:
    """Generate one P-256 key pair; return the public halves and where the private half lives."""
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                    "-out", f"{directory}/key.pem"], check=True)
    spki = openssl("ec", "-in", f"{directory}/key.pem", "-pubout", "-outform", "DER")
    jwk = jwk_from_spki(spki)
    private_pkcs8 = openssl("pkcs8", "-topk8", "-nocrypt", "-in", f"{directory}/key.pem",
                            "-outform", "DER")
    return {"jwk": jwk, "pem": f"{directory}/key.pem", "private_pkcs8": private_pkcs8}


def main() -> None:
    import tempfile
    work = tempfile.mkdtemp(prefix="serein-e2e-keys-")
    accounts = []
    for username in ("alpha", "bravo"):
        row = sql(f"SELECT id FROM accounts WHERE username='{username}'")
        if not row:
            raise SystemExit(f"account {username} is missing; run the API register/login flow first")
        user_id = row.splitlines()[0]
        device_id = str(uuid.uuid4())
        label = f"{username} e2e device"
        sql(f"INSERT INTO devices (id,user_id,label,platform) VALUES ('{device_id}','{user_id}','{label}','web')")
        sql(f"UPDATE accounts SET main_device_id='{device_id}', main_device_designated=TRUE WHERE id='{user_id}'")
        # A live auth session is what makes a device eligible as a call target.
        sql(f"INSERT INTO auth_sessions (token_hash,user_id,device_id,expires_at) "
            f"VALUES (sha256(('{device_id}'||random()::text)::bytea),'{user_id}','{device_id}',"
            f"now()+interval '2 hours')")
        layer1 = make_key(work)
        layer2 = make_key(work)
        signing = make_key(work)
        fingerprint = hashlib.sha256(json.dumps(layer1["jwk"], sort_keys=True).encode()).hexdigest()
        sql("INSERT INTO device_public_keys (device_id,user_id,algorithm,public_key,layer2_public_key,"
            "fingerprint,key_version,ratchet_version,signing_public_key,key_epoch) VALUES ("
            f"'{device_id}','{user_id}','ECDH-P256','{json.dumps(layer1['jwk'])}',"
            f"'{json.dumps(layer2['jwk'])}','{fingerprint}',1,3,'{json.dumps(signing['jwk'])}',1)")
        accounts.append({"username": username, "userId": user_id, "deviceId": device_id,
                         "layer1Pem": layer1["pem"], "layer2Pem": layer2["pem"],
                         "signingPem": signing["pem"],
                         "signingJwk": signing["jwk"]})
    # Mutual accepted contact.
    a, b = accounts
    sql(f"INSERT INTO contacts (owner_id,contact_id,contact_display_name) VALUES "
        f"('{a['userId']}','{b['userId']}','Bravo'),('{b['userId']}','{a['userId']}','Alpha') "
        f"ON CONFLICT DO NOTHING")
    handoff = {"accounts": accounts, "deviceCertificateB64": DEVCERT, "pinB64": PIN,
               "proofChallengeB64": CHAL, "proofSignatureB64": SIG}
    json.dump(handoff, open(OUT, "w"))
    for account in accounts:
        print(f"provisioned {account['username']}: user {account['userId']} device {account['deviceId']}")


if __name__ == "__main__":
    main()

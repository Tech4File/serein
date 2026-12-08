#!/usr/bin/env python3
"""Generate the disposable TLS material the local QUIC/MOQT relay needs — and, optionally,
make this machine trust it.

Why this exists, in two parts.

**Part one: the relay will not start without it.** `SEREIN_QUIC_LISTEN_ADDR` is ignored
unless a certificate and key are also configured, so a Codespace that only sets the address
gets an API with no call relay at all: the Web client connects, rings nobody, and calling
looks broken for a reason that has nothing to do with calling.

**Part two: a self-signed leaf certificate is not enough.** The native companion verifies the
relay through the *platform trust store* (`rustls-platform-verifier`, ordinary WebPKI checks
on the server name). A self-signed leaf is trusted by nothing, so the companion's QUIC
handshake fails before a single byte of call control is sent. That is why this script issues a
**small local CA** and signs the relay certificate with it: `--trust` installs the CA into this
machine's trust store, and then the companion, `curl`, and the browser all accept the relay
without any verification being switched off.

The trust step is deliberately separate and loudly labelled:

  * the CA is generated once and reused, so re-running the script does not churn trust;
  * `--trust` is opt-in, and says exactly which file it installed and where;
  * `--untrust` removes it again;
  * everything lives under a gitignored directory and is **development material only** — it
    grants trust to one throwaway local relay and must never touch a real deployment.

Usage:
  python3 scripts/dev_quic_tls.py --out .devcontainer/tls            # create/reuse material
  python3 scripts/dev_quic_tls.py --out .devcontainer/tls --trust    # + make this machine trust it
  python3 scripts/dev_quic_tls.py --out .devcontainer/tls --check    # verify the pair is usable
  python3 scripts/dev_quic_tls.py --out .devcontainer/tls --untrust  # remove the trust anchor
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

# Always present: the loopback names a developer reaches the relay by.
BASE_SANS = ["DNS:localhost", "IP:127.0.0.1", "IP:::1"]
CA_DAYS = 365
LEAF_DAYS = 90
# Where a Debian/Ubuntu image keeps locally trusted anchors, and the bundle `update-ca-certificates`
# rebuilds. Both are checked, because a container may have one and not the other.
CA_DIR = Path("/usr/local/share/ca-certificates")
CA_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")


def openssl(*args: str) -> str:
    result = subprocess.run(["openssl", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"openssl {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def fingerprint(path: Path) -> str:
    der = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-outform", "DER"],
        capture_output=True,
        check=True,
    ).stdout
    return hashlib.sha256(der).hexdigest()


def make_ca(out: Path) -> tuple[Path, Path]:
    """The local trust anchor. Reused while it exists and is still valid."""
    ca_key, ca_cert = out / "ca-key.pem", out / "ca-cert.pem"
    if ca_key.exists() and ca_cert.exists():
        check = subprocess.run(
            ["openssl", "x509", "-in", str(ca_cert), "-noout", "-checkend", "86400"],
            capture_output=True,
        )
        if check.returncode == 0:
            return ca_key, ca_cert
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", str(ca_key), "-out", str(ca_cert),
        "-days", str(CA_DAYS), "-subj", "/CN=Serein Dev Local CA",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    os.chmod(ca_key, 0o600)
    return ca_key, ca_cert


def extra_sans(hosts: list[str]) -> list[str]:
    """Turn `--san` values into SAN entries, refusing anything that is not a plain name.

    The companion verifies the relay certificate against the **HTTPS origin's** hostname, so a
    deployment whose relay sits behind a tunnel needs that origin name in the certificate even
    though clients dial a different host altogether. Getting this wrong is not subtle: the QUIC
    handshake fails and every call dies with no visible reason.
    """
    entries = []
    for host in hosts:
        host = host.strip()
        if not host:
            continue
        if any(ch in host for ch in "/:@?#[] \t") or len(host) > 253:
            raise SystemExit(f"--san {host!r} is not a plain hostname")
        entries.append(f"DNS:{host}")
    return entries


def make_leaf(out: Path, ca_key: Path, ca_cert: Path, sans: list[str]) -> tuple[Path, Path]:
    cert, key = out / "cert.pem", out / "key.pem"
    csr = out / "cert.csr"
    ext = out / "cert.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName={','.join(sans)}\n"
    )
    openssl(
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", "/CN=localhost",
    )
    openssl(
        "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(cert), "-days", str(LEAF_DAYS),
        "-extfile", str(ext),
    )
    for leftover in (csr, ext):
        leftover.unlink(missing_ok=True)
    os.chmod(key, 0o600)
    return cert, key


def leaf_chain_is_valid(cert: Path, ca_cert: Path) -> tuple[bool, str]:
    result = subprocess.run(
        ["openssl", "verify", "-CAfile", str(ca_cert), str(cert)],
        capture_output=True, text=True,
    )
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def san_of(cert: Path) -> str:
    text = openssl("x509", "-in", str(cert), "-noout", "-text")
    return next(
        (line.strip() for line in text.splitlines() if "DNS:" in line),
        "",
    )


def trust_state(ca_cert: Path) -> str:
    """`installed`, `bundle-only`, or `absent` — whichever is true for this machine."""
    target = CA_DIR / "serein-dev-local-ca.crt"
    in_dir = target.exists() and target.read_bytes() == ca_cert.read_bytes()
    in_bundle = CA_BUNDLE.exists() and ca_cert.read_bytes().split(b"-----END CERTIFICATE-----")[0].strip() in CA_BUNDLE.read_bytes()
    if in_dir and in_bundle:
        return "installed"
    if in_bundle:
        return "bundle-only"
    return "absent"


def trust(ca_cert: Path, *, remove: bool = False) -> int:
    target = CA_DIR / "serein-dev-local-ca.crt"
    if remove:
        if target.exists():
            target.unlink()
            print(f"removed trust anchor {target}")
        subprocess.run(["update-ca-certificates", "--fresh"], capture_output=True)
        print("system trust store rebuilt without the dev CA")
        return 0
    if os.geteuid() != 0:
        print("--trust needs root: re-run with sudo, or install the CA by hand:", file=sys.stderr)
        print(f"  sudo cp {ca_cert} {target} && sudo update-ca-certificates", file=sys.stderr)
        return 2
    CA_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ca_cert, target)
    result = subprocess.run(["update-ca-certificates"], capture_output=True, text=True)
    if result.returncode != 0:
        print(f"update-ca-certificates failed: {result.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"installed trust anchor {target}")
    print("this machine now trusts certificates signed by the Serein dev CA — local development only")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate (and optionally trust) a dev TLS pair for the QUIC relay.")
    parser.add_argument("--out", default=".devcontainer/tls", help="directory for the CA and relay pair")
    parser.add_argument("--days", type=int, default=LEAF_DAYS, help="leaf certificate lifetime in days")
    parser.add_argument(
        "--san", action="append", default=[],
        help="extra DNS name the certificate must cover (the HTTPS origin's host, on a tunnelled deployment)",
    )
    parser.add_argument("--force", action="store_true", help="replace existing material")
    parser.add_argument("--print-env", action="store_true", help="print the exports the API needs")
    parser.add_argument("--check", action="store_true", help="verify the existing pair and exit")
    parser.add_argument("--trust", action="store_true", help="install the dev CA in this machine's trust store")
    parser.add_argument("--untrust", action="store_true", help="remove the dev CA from the trust store")
    args = parser.parse_args()

    out = Path(args.out).resolve()
    ca_cert = out / "ca-cert.pem"

    if args.untrust:
        return trust(ca_cert, remove=True)

    if args.check:
        cert, key = out / "cert.pem", out / "key.pem"
        missing = [str(path) for path in (cert, key) if not path.exists()]
        if missing:
            print(f"missing: {', '.join(missing)}", file=sys.stderr)
            return 1
        ok, detail = leaf_chain_is_valid(cert, ca_cert) if ca_cert.exists() else (True, "self-signed")
        print(f"{'ok' if ok else 'invalid'}: {cert} (sha256 {fingerprint(cert)})")
        print(f"signed by: {'dev CA ' + str(ca_cert) if ca_cert.exists() else 'itself (self-signed)'}")
        print(f"trust store: {trust_state(ca_cert) if ca_cert.exists() else 'n/a'}")
        if not ok:
            print(detail, file=sys.stderr)
            return 1
        return 0

    out.mkdir(parents=True, exist_ok=True)
    existing = (out / "cert.pem", out / "key.pem")
    if all(path.exists() for path in existing) and not args.force and ca_cert.exists():
        print(f"reusing {out/'cert.pem'} (sha256 {fingerprint(out/'cert.pem')})")
    else:
        ca_key, ca_cert = make_ca(out)
        cert, _ = make_leaf(out, ca_key, ca_cert, BASE_SANS + extra_sans(args.san))
        print(f"wrote {cert.name}, {ca_cert.name} and their keys in {out} (valid {args.days} days, dev only)")
        print(f"relay certificate sha256 {fingerprint(cert)}")
        print(f"dev CA sha256 {fingerprint(ca_cert)}")

    print(f"subjectAltName {san_of(out/'cert.pem')}")
    print(f"trust store: {trust_state(ca_cert)} (run --trust to install)")

    if args.trust:
        code = trust(ca_cert)
        if code != 0:
            return code

    if args.print_env:
        print(f"export SEREIN_QUIC_TLS_CERT_PEM={out/'cert.pem'}")
        print(f"export SEREIN_QUIC_TLS_KEY_PEM={out/'key.pem'}")
        print(f"export SSL_CERT_FILE={ca_cert}   # rustls-platform-verifier, for processes this shell starts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

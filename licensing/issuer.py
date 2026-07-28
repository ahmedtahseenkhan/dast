"""Vendor-side license tooling — run this on YOUR machine, never the client's.

This is the private half of the licensing scheme. It generates the Ed25519 key
pair and signs license files. Keep the private key secret; if it leaks, anyone can
mint licenses.

    # 1. One time: create a key pair. Save the private key somewhere safe.
    python -m licensing.issuer keygen --out vendor-license-key.pem
    #    -> prints the PUBLIC key hex. Paste it into licensing/gate.py
    #       (EMBEDDED_PUBKEY_HEX) or set DAST_LICENSE_PUBKEY on the client host.

    # 2. Per client: mint a time-limited license file to hand over.
    python -m licensing.issuer issue \
        --key vendor-license-key.pem --client "Acme Corp" --days 5 \
        --out license.key

The client drops ``license.key`` next to the app (mounted at the path in
DAST_LICENSE_FILE, default <data-dir>/license.key) and the API enforces expiry.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{path} is not an Ed25519 private key")
    return key


def cmd_keygen(args: argparse.Namespace) -> int:
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    out = Path(args.out)
    if out.exists() and not args.force:
        raise SystemExit(f"{out} already exists (use --force to overwrite)")
    out.write_bytes(pem)
    out.chmod(0o600)
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    print(f"Private key written to {out} (keep this SECRET)")
    print("\nPublic key hex (embed in licensing/gate.py or set DAST_LICENSE_PUBKEY):")
    print(f"\n    {pub_hex}\n")
    return 0


def cmd_pubkey(args: argparse.Namespace) -> int:
    """Print the public key hex for an existing private key, so a client build can
    be re-packaged without regenerating (and invalidating) the key pair."""
    priv = _load_private_key(Path(args.key))
    print(
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        .hex()
    )
    return 0


def cmd_issue(args: argparse.Namespace) -> int:
    priv = _load_private_key(Path(args.key))
    now = int(time.time())
    if args.expires_at is not None:
        expires_at = int(args.expires_at)
    else:
        expires_at = now + int(args.days * 86400)
    payload = {
        "client": args.client,
        "issued_at": now,
        "expires_at": expires_at,
        "features": [f.strip() for f in (args.features or "").split(",") if f.strip()],
    }
    if args.note:
        payload["note"] = args.note
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = priv.sign(payload_bytes)
    license_line = f"{_b64url(payload_bytes)}.{_b64url(signature)}"

    out = Path(args.out)
    out.write_text(license_line + "\n", encoding="ascii")
    from datetime import UTC, datetime

    expiry_iso = datetime.fromtimestamp(expires_at, UTC).isoformat()
    print(f"License written to {out}")
    print(f"  client:     {args.client}")
    print(f"  expires_at: {expires_at}  ({expiry_iso})")
    if payload["features"]:
        print(f"  features:   {', '.join(payload['features'])}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Sanity-check a license against a public key (hex or PEM), locally."""
    key_arg = args.pubkey
    p = Path(key_arg)
    if p.exists():
        pub = serialization.load_pem_public_key(p.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            raise SystemExit("not an Ed25519 public key")
    else:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_arg))
    import os

    os.environ["DAST_LICENSE_PUBKEY"] = pub.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
    from .gate import check_license

    status = check_license(args.license)
    print(json.dumps(status.to_dict(), indent=2))
    return 0 if status.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="licensing.issuer", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="generate a signing key pair")
    g.add_argument("--out", default="vendor-license-key.pem", help="private key output path")
    g.add_argument("--force", action="store_true", help="overwrite an existing key")
    g.set_defaults(func=cmd_keygen)

    p = sub.add_parser("pubkey", help="print the public key hex for a private key")
    p.add_argument("--key", required=True, help="vendor private key PEM")
    p.set_defaults(func=cmd_pubkey)

    i = sub.add_parser("issue", help="sign a time-limited license file")
    i.add_argument("--key", required=True, help="vendor private key PEM")
    i.add_argument("--client", required=True, help="client name recorded in the license")
    i.add_argument("--days", type=float, default=5.0, help="validity in days (default 5)")
    i.add_argument("--expires-at", type=int, default=None,
                   help="explicit unix expiry (overrides --days)")
    i.add_argument("--features", default="", help="comma-separated feature flags")
    i.add_argument("--note", default="", help="free-text note")
    i.add_argument("--out", default="license.key", help="license output path")
    i.set_defaults(func=cmd_issue)

    v = sub.add_parser("verify", help="verify a license file against a public key")
    v.add_argument("--pubkey", required=True, help="public key hex or PEM path")
    v.add_argument("--license", required=True, help="license file path")
    v.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

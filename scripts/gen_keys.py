"""Generate an ES256 (P-256) JWT signing keypair into ./secrets (gitignored).

Used from Phase 3 onward. The private key file is written with owner-only
permissions where the platform supports it. Refuses to overwrite without --force.

Usage:  uv run python -m scripts.gen_keys [--out secrets] [--force]
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.security import jwk_thumbprint


def generate(out_dir: Path, *, force: bool = False) -> str:
    out_dir.mkdir(parents=True, exist_ok=True)
    private_path = out_dir / "jwt_private.pem"
    public_path = out_dir / "jwt_public.pem"
    if not force and any(p.exists() for p in (private_path, public_path)):
        raise FileExistsError(f"keys already exist in {out_dir}; use --force to replace")

    key = ec.generate_private_key(ec.SECP256R1())
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # kid is derived (RFC 7638 thumbprint), so nothing else needs to be stored.
    kid = jwk_thumbprint(key.public_key())

    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(private_pem)
    public_path.write_bytes(public_pem)
    return kid


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("secrets"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    kid = generate(args.out, force=args.force)
    print(f"wrote ES256 keypair to {args.out} (kid={kid})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

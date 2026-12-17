"""Dependency co-resolution (FastAPI + FastMCP) and key generation."""

from __future__ import annotations

from importlib.metadata import version
from pathlib import Path

import fastapi
import fastmcp
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.security import jwk_thumbprint
from scripts.gen_keys import generate


def test_fastapi_and_fastmcp_import_together() -> None:
    assert fastapi.__version__
    assert fastmcp.__version__
    assert version("starlette")


def test_gen_keys_writes_p256_keypair_and_refuses_overwrite(tmp_path: Path) -> None:
    kid = generate(tmp_path)
    private = serialization.load_pem_private_key(
        (tmp_path / "jwt_private.pem").read_bytes(), password=None
    )
    assert isinstance(private, ec.EllipticCurvePrivateKey)
    assert private.curve.name == "secp256r1"
    assert kid == jwk_thumbprint(private.public_key())
    with pytest.raises(FileExistsError):
        generate(tmp_path)

from __future__ import annotations

import base64
import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

from kadavuchol.verify import verify_password

ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")


def _node(script: str, *args: str) -> str:
    result = subprocess.run(
        ["node", "-e", script, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return result.stdout.strip()


def test_node_suite_passes() -> None:
    result = subprocess.run(
        ["node", "adapters/node/test.js"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    assert "passed" in result.stdout


def test_node_hash_verifies_in_python() -> None:
    encoded = _node(
        "const k=require('./adapters/node/kadavuchol');"
        "k.hashPassword('cross language passphrase').then((hash)=>console.log(hash));"
    )
    assert encoded.startswith("scrypt:131072:8:1$")
    assert verify_password("cross language passphrase", encoded).ok is True
    assert verify_password("wrong", encoded).ok is False


def test_python_pbkdf2_verifies_in_node() -> None:
    salt = "nodecross"
    iterations = 600_000
    digest = base64.b64encode(hashlib.pbkdf2_hmac("sha256", b"python passphrase", salt.encode(), iterations, 32)).decode()
    encoded = f"pbkdf2_sha256${iterations}${salt}${digest}"
    output = _node(
        "const k=require('./adapters/node/kadavuchol');"
        "k.verifyPassword(process.argv[1], process.argv[2]).then((ok)=>console.log(ok));",
        "python passphrase",
        encoded,
    )
    assert output == "true"

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FILES = [
    ROOT / "adapters/laravel/KadavucholHasher.php",
    ROOT / "adapters/laravel/KadavucholUserProvider.php",
]


def test_laravel_sources_are_present_and_conservative() -> None:
    for path in FILES:
        assert path.exists(), path
        source = path.read_text(encoding="utf-8")
        assert "declare(strict_types=1);" in source
        assert "eval(" not in source
        assert "unserialize(" not in source
        assert "shell_exec(" not in source
    provider = FILES[1].read_text(encoding="utf-8")
    assert provider.index("password") < provider.index("needsRehash")
    assert "forceFill" in provider
    assert "Throwable" in provider
    hasher = FILES[0].read_text(encoding="utf-8")
    assert "password_hash" in hasher
    assert "password_verify" in hasher
    assert "PASSWORD_ARGON2ID" in hasher
    assert "MIN_MEMORY_COST" in hasher


def test_laravel_readme_documents_rollback_and_benchmarking() -> None:
    readme = (ROOT / "adapters/laravel/README.md").read_text(encoding="utf-8")
    assert "backup" in readme.lower()
    assert "benchmark" in readme.lower()
    assert "PASSWORD_ARGON2ID" in readme


@pytest.mark.skipif(shutil.which("php") is None, reason="PHP is not installed")
def test_laravel_php_syntax() -> None:
    for path in FILES:
        result = subprocess.run(
            ["php", "-l", str(path)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr

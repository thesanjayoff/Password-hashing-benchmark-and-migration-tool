from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "adapters/spring"
SOURCE = ADAPTER / "src/main/java/dev/kadavuchol/spring/KadavucholPasswordEncoder.java"


def test_spring_adapter_source_and_pom_are_present() -> None:
    assert SOURCE.exists()
    assert (ADAPTER / "src/test/java/dev/kadavuchol/spring/KadavucholPasswordEncoderTest.java").exists()
    pom = (ADAPTER / "pom.xml").read_text(encoding="utf-8")
    assert "spring-security-crypto" in pom
    assert "bcprov-jdk18on" in pom
    assert "<maven.compiler.release>17</maven.compiler.release>" in pom
    source = SOURCE.read_text(encoding="utf-8")
    assert "Argon2PasswordEncoder" in source
    assert "DelegatingPasswordEncoder" in source
    assert "Pbkdf2PasswordEncoder" in source
    assert "MEMORY_KIB = 65536" in source
    assert "ITERATIONS = 3" in source
    assert "PARALLELISM = 4" in source


def test_spring_readme_documents_upgrade_and_memory_limit() -> None:
    readme = (ADAPTER / "README.md").read_text(encoding="utf-8")
    assert "UserDetailsPasswordService" in readme
    assert "64 MiB" in readme
    assert "backup" in readme.lower()


@pytest.mark.skipif(shutil.which("mvn") is None, reason="Maven is not installed")
def test_spring_maven_tests() -> None:
    result = subprocess.run(
        ["mvn", "-f", str(ADAPTER / "pom.xml"), "test", "-q"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

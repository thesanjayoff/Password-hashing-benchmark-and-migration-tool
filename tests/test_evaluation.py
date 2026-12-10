from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_evaluation_artifact_is_labelled_and_complete() -> None:
    data = json.loads((ROOT / "evaluation/benchmark-windows-2026-12-10.json").read_text(encoding="utf-8"))
    assert data["tool_version"]
    assert "Windows" in data["host"]["platform"]
    assert data["config"]["samples"] == 7
    names = {item["algorithm"] for item in data["measurements"]}
    assert {"argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "pbkdf2_sha512"} <= names
    for measurement in data["measurements"]:
        assert measurement["verified"] is True
        assert measurement["p95_ms"] > 0
        assert "$" not in measurement["masked"] or "..." in measurement["masked"]


def test_evaluation_readme_does_not_claim_universal_results() -> None:
    text = (ROOT / "evaluation/README.md").read_text(encoding="utf-8")
    assert "This is one machine's result" in text
    assert "not a universal ranking" in text
    assert "Limitations" in text
    assert "scrypt" in text

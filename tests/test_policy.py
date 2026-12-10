from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from kadavuchol.policy import PolicyError, load_policy, policy_warnings, suggested_review_date


def test_default_policy_has_citations_and_nist_policy() -> None:
    policy = load_policy()
    assert policy.version == "2026.1"
    argon2 = policy.algorithm("argon2id")
    assert argon2 and argon2["minimum"]["m"] >= 19456
    assert policy.password_policy["max_length_supported"] >= 64
    assert policy.password_policy["composition_rules"] == "discouraged"
    assert policy.password_policy["periodic_rotation"].startswith("discouraged")
    assert any("NIST" in item["title"] for item in policy.sources)


def test_overrides_deep_merge_and_mark_org_version(tmp_path: Path) -> None:
    overrides = tmp_path / "org.json"
    overrides.write_text(
        json.dumps({"algorithms": {"bcrypt": {"minimum": {"cost": 11}}}, "stale_after_days": 30}),
        encoding="utf-8",
    )
    policy = load_policy(overrides_path=overrides)
    assert policy.version.endswith("+org")
    assert policy.algorithm("bcrypt")["minimum"]["cost"] == 11
    assert policy.algorithm("bcrypt")["recommended"]["cost"] == 12
    assert policy.stale_after_days == 30
    assert any(item["id"] == "organization-policy" for item in policy.sources)


def test_override_rejects_unknown_algorithm(tmp_path: Path) -> None:
    overrides = tmp_path / "org.json"
    overrides.write_text(json.dumps({"algorithms": {"not-a-hash": {}}}), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(overrides_path=overrides)


def test_stale_policy_is_reported() -> None:
    policy = load_policy()
    future = date(2030, 1, 1)
    assert policy.stale_info(future)["stale"] is True
    assert any("review" in warning.lower() or "old" in warning.lower() for warning in policy_warnings(policy, future))


def test_suggested_review_date_is_iso() -> None:
    value = suggested_review_date(30, today=date(2026, 1, 1))
    assert value == "2026-01-31"

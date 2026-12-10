from __future__ import annotations

import json

import pytest

from kadavuchol.cli import main
from kadavuchol.cost import (
    CostModelError,
    compare_algorithms,
    estimate_cost,
    humanize_duration,
    load_examples,
    reference_rate,
)


def test_exact_and_scaled_reference_rates() -> None:
    data = load_examples()
    rate, _ = reference_rate("bcrypt", {"cost": 12}, data)
    assert rate == 175
    rate, source = reference_rate("bcrypt", {"cost": 11}, data)
    assert rate == 350
    assert "halves" in source
    rate, _ = reference_rate("scrypt", {"N": 131072, "r": 8, "p": 1}, data)
    assert rate == 300
    rate, _ = reference_rate("pbkdf2_sha256", {"iterations": 300_000}, data)
    assert rate == 6400
    rate, _ = reference_rate("md5", {}, data)
    assert rate == 164_000_000_000


def test_unknown_memory_hard_configuration_is_refused() -> None:
    with pytest.raises(CostModelError, match="no illustrative rate"):
        reference_rate("argon2id", {"m": 19456, "t": 2, "p": 1})


def test_estimate_scales_with_parallelism_and_cost() -> None:
    one = estimate_cost("bcrypt", {"cost": 12}, 175_00)
    assert one.seconds == pytest.approx(100.0)
    assert one.hours == pytest.approx(100 / 3600)
    assert one.rental_cost_usd == pytest.approx((100 / 3600) * 0.5)
    assert one.accelerator_hours == pytest.approx(100 / 3600)
    two = estimate_cost("bcrypt", {"cost": 12}, 175_00, parallel=2)
    assert two.seconds == pytest.approx(50.0)
    assert two.rental_cost_usd == pytest.approx((50 / 3600) * 2 * 0.5)


def test_compare_is_sorted_and_includes_policy_algorithms() -> None:
    report = compare_algorithms(10**9)
    names = {item.algorithm for item in report.estimates}
    assert {"argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "md5"} <= names
    seconds = [item.seconds for item in report.estimates]
    assert seconds == sorted(seconds, reverse=True)
    assert "not measurements" in report.assumptions["rates"]


def test_humanize_duration_is_readable() -> None:
    assert humanize_duration(0.005) == "5.0 ms"
    assert humanize_duration(90) == "1.5 minutes"
    assert humanize_duration(7200) == "2.0 hours"


def test_bad_inputs_are_rejected() -> None:
    with pytest.raises(CostModelError):
        estimate_cost("bcrypt", {"cost": 12}, 0)
    with pytest.raises(CostModelError):
        estimate_cost("bcrypt", {"cost": 12}, 10, parallel=0)


def test_cli_single_estimate_json(capsys) -> None:
    code = main(
        [
            "cost",
            "--algorithm",
            "bcrypt",
            "--params",
            '{"cost": 12}',
            "--guesses",
            "17500",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["estimates"][0]["seconds"] == pytest.approx(100.0)


def test_cli_compare_table(capsys) -> None:
    assert main(["cost", "--compare", "--guesses", "1e9"]) == 0
    out = capsys.readouterr().out
    assert "argon2id" in out
    assert "does not run a cracking job" in out

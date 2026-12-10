from __future__ import annotations

from kadavuchol.benchmark import Measurement
from kadavuchol.recommend import RecommendationRequest, format_report, recommend


def test_default_prefers_argon2id() -> None:
    report = recommend(RecommendationRequest(memory_budget_mib=64, long_passwords=True))
    assert report.recommendations[0].algorithm == "argon2id"
    assert report.recommendations[0].params["m"] >= 19456


def test_fips_constraint_leaves_only_pbkdf2() -> None:
    report = recommend(RecommendationRequest(fips_required=True))
    algorithms = {item.algorithm for item in report.recommendations}
    assert algorithms == {"pbkdf2_sha256", "pbkdf2_sha512"}
    assert any("FIPS" in item["reason"] for item in report.rejected)


def test_small_memory_budget_rejects_memory_hard_options() -> None:
    report = recommend(RecommendationRequest(memory_budget_mib=8, long_passwords=False))
    assert {item.algorithm for item in report.recommendations} == {"bcrypt", "pbkdf2_sha256", "pbkdf2_sha512"}
    assert all(item.algorithm not in {"argon2id", "scrypt"} for item in report.recommendations)


def test_measured_result_is_used_when_it_fits() -> None:
    measured = Measurement(
        algorithm="argon2id",
        params={"m": 32768, "t": 2, "p": 1},
        name="argon2id(m=32768, p=1, t=2)",
        samples=3,
        warmups=0,
        p50_ms=50.0,
        p95_ms=75.0,
        p99_ms=80.0,
        mean_ms=55.0,
        stdev_ms=4.0,
        min_ms=45.0,
        max_ms=80.0,
        hashes_per_second=18.0,
        verified=True,
    )
    report = recommend(RecommendationRequest(latency_budget_ms=100), measurements=[measured])
    argon = next(item for item in report.recommendations if item.algorithm == "argon2id")
    assert argon.parameter_source == "measured"
    assert argon.params["m"] == 32768
    assert argon.measured_p95_ms == 75.0


def test_report_contains_citations_and_disclaimer() -> None:
    text = format_report(recommend())
    assert "citations:" in text
    assert "not a security guarantee" in text


def test_over_budget_measurement_is_reported_not_hidden() -> None:
    measured = Measurement(
        algorithm="scrypt",
        name="scrypt(N=131072, r=8, p=1)",
        params={"N": 131072, "r": 8, "p": 1},
        samples=1,
        warmups=0,
        mean_ms=500.0,
        p50_ms=500.0,
        p95_ms=500.0,
        p99_ms=500.0,
        min_ms=500.0,
        max_ms=500.0,
        stdev_ms=0.0,
        hashes_per_second=2.0,
        concurrent_hashes_per_second=2.0,
        concurrency=1,
        memory_peak_mib=128.0,
        memory_delta_mib=0.0,
        verified=True,
    )
    report = recommend(RecommendationRequest(latency_budget_ms=100), measurements=[measured])
    scrypt = next(item for item in report.recommendations if item.algorithm == "scrypt")
    assert scrypt.measured_p95_ms == 500.0
    assert scrypt.parameter_source == "measured"
    assert "exceeds" in scrypt.fit

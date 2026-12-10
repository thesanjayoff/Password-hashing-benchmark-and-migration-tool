from __future__ import annotations

from pathlib import Path

from kadavuchol.benchmark import (
    BenchmarkRun,
    BenchmarkTarget,
    Measurement,
    default_targets,
    load_run,
    measure_target,
    save_run,
    summary_table,
)


def test_default_targets_follow_policy_recommendations() -> None:
    targets = default_targets()
    names = {target.algorithm for target in targets}
    assert {"argon2id", "scrypt", "bcrypt", "pbkdf2_sha256"} <= names
    argon = next(target for target in targets if target.algorithm == "argon2id")
    assert argon.params["m"] >= 19456


def test_measure_fast_hash_returns_real_timings() -> None:
    measurement = measure_target(
        BenchmarkTarget("md5", {}),
        samples=3,
        warmups=0,
        concurrency=2,
        measure_memory_usage=False,
    )
    assert measurement.samples == 3
    assert measurement.verified is True
    assert measurement.p50_ms > 0
    assert measurement.p95_ms >= measurement.p50_ms
    assert measurement.concurrent_hashes_per_second is not None
    assert measurement.masked


def test_save_and_load_roundtrip(tmp_path: Path) -> None:
    measurement = Measurement(
        algorithm="md5",
        params={},
        name="md5",
        samples=1,
        warmups=0,
        p50_ms=1.0,
        p95_ms=1.0,
        p99_ms=1.0,
        mean_ms=1.0,
        stdev_ms=0.0,
        min_ms=1.0,
        max_ms=1.0,
        hashes_per_second=1000.0,
        verified=True,
        masked="abc...<4 chars>",
    )
    run = BenchmarkRun(
        created_at="2026-01-01T00:00:00+00:00",
        tool_version="test",
        host={"platform": "test"},
        config={"samples": 1},
        measurements=[measurement],
    )
    path = save_run(run, tmp_path / "run.json")
    loaded = load_run(path)
    assert loaded.measurements[0].algorithm == "md5"
    assert "md5" in summary_table(loaded.measurements)

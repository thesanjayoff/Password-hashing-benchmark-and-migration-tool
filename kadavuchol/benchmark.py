"""Reproducible benchmark and parameter calibration.

Only the machine that runs the benchmark is measured. Results are stored with
hardware and software metadata so they can be compared honestly. Nothing in
this module guesses a number: every timing and memory figure comes from a
local run, and any calibrated parameter is verified before it is reported.
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_LATENCY_P95_MS,
    DEFAULT_MEMORY_BUDGET_MIB,
    profiles_dir,
)
from .formats import detect
from .hashing import hash_for_benchmark
from .policy import Policy, load_policy
from .verify import verify_password

BENCHMARK_PASSWORD = "correct horse battery staple benchmark"
DEFAULT_SAMPLES = 5
DEFAULT_WARMUPS = 1


@dataclass(frozen=True)
class BenchmarkTarget:
    algorithm: str
    params: dict[str, Any] = field(default_factory=dict)
    label: str = ""

    @property
    def name(self) -> str:
        if self.label:
            return self.label
        shown = ", ".join(f"{key}={value}" for key, value in sorted(self.params.items()))
        return f"{self.algorithm}({shown})" if shown else self.algorithm


@dataclass
class Measurement:
    algorithm: str
    params: dict[str, Any]
    name: str
    samples: int
    warmups: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float
    stdev_ms: float
    min_ms: float
    max_ms: float
    hashes_per_second: float
    concurrency: int = 1
    concurrent_hashes_per_second: float | None = None
    memory_peak_mib: float | None = None
    memory_delta_mib: float | None = None
    verified: bool = True
    masked: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def meets(self) -> dict[str, bool]:
        return {"verified": self.verified}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BenchmarkRun:
    created_at: str
    tool_version: str
    host: dict[str, Any]
    config: dict[str, Any]
    measurements: list[Measurement]
    command: str = "benchmark"

    def to_dict(self) -> dict[str, Any]:
        return {
            "created_at": self.created_at,
            "tool_version": self.tool_version,
            "host": self.host,
            "config": self.config,
            "command": self.command,
            "measurements": [item.to_dict() for item in self.measurements],
        }


def host_metadata() -> dict[str, Any]:
    info: dict[str, Any] = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
    }
    try:
        import psutil

        vm = psutil.virtual_memory()
        info["memory_total_mib"] = round(vm.total / (1024 * 1024), 1)
        info["memory_available_mib"] = round(vm.available / (1024 * 1024), 1)
    except Exception:
        pass
    return info


def _percentile(sorted_values: list[float], fraction: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    index = (len(sorted_values) - 1) * fraction
    lower = int(index)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = index - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def _sample_once(password: str, target: BenchmarkTarget) -> tuple[float, str]:
    start = time.perf_counter()
    encoded = hash_for_benchmark(password, target.algorithm, target.params)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return elapsed_ms, encoded


def measure_memory(password: str, target: BenchmarkTarget) -> tuple[float | None, float | None]:
    """Measure peak working set in a fresh child process.

    Peak working set is sampled by the child with psutil. On platforms where
    peak working set is unavailable, the reported value is the observed RSS
    delta, which is a lower bound. Both are explicitly labelled as estimates.
    """

    code = r"""
import json, os, sys
from kadavuchol.hashing import hash_for_benchmark
try:
    import psutil
except Exception:
    print(json.dumps({"error": "psutil unavailable"}))
    raise SystemExit(0)
proc = psutil.Process(os.getpid())
before = proc.memory_info()
encoded = hash_for_benchmark(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]))
after = proc.memory_info()
peak = getattr(after, "peak_wset", None)
print(json.dumps({
    "rss_before": before.rss,
    "rss_after": after.rss,
    "peak_wset": peak,
    "masked": encoded[:7] + "...",
}))
"""
    try:
        completed = subprocess.run(
            [sys.executable, "-c", code, password, target.algorithm, json.dumps(target.params)],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return None, None
        data = json.loads(completed.stdout.strip().splitlines()[-1])
        if "error" in data:
            return None, None
        delta = max(0, int(data["rss_after"]) - int(data["rss_before"])) / (1024 * 1024)
        peak = data.get("peak_wset")
        if peak is not None:
            peak_mib = max(delta, (int(peak) - int(data["rss_before"])) / (1024 * 1024))
        else:
            peak_mib = delta
        return round(peak_mib, 2), round(delta, 2)
    except Exception:
        return None, None


def measure_target(
    target: BenchmarkTarget,
    *,
    samples: int = DEFAULT_SAMPLES,
    warmups: int = DEFAULT_WARMUPS,
    concurrency: int = 1,
    password: str = BENCHMARK_PASSWORD,
    measure_memory_usage: bool = True,
) -> Measurement:
    if samples < 1:
        raise ValueError("samples must be at least 1")
    if concurrency < 1:
        raise ValueError("concurrency must be at least 1")
    for _ in range(max(0, warmups)):
        hash_for_benchmark(password, target.algorithm, target.params)

    encoded = ""
    values: list[float] = []
    for _ in range(samples):
        elapsed_ms, encoded = _sample_once(password, target)
        values.append(elapsed_ms)
    values.sort()
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values) if len(values) > 1 else 0.0
    notes: list[str] = []
    verified = False
    if encoded:
        verified = verify_password(password, encoded).ok
        if not verified:
            notes.append("verification of the produced hash failed; do not use this result")
    info = detect(encoded)
    masked = info.masked() if info else ""

    concurrent_throughput = None
    if concurrency > 1:
        total = samples * concurrency
        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [
                pool.submit(hash_for_benchmark, password, target.algorithm, target.params)
                for _ in range(total)
            ]
            for future in futures:
                future.result()
        elapsed = time.perf_counter() - start
        concurrent_throughput = round(total / elapsed, 2) if elapsed > 0 else None

    peak = delta = None
    if measure_memory_usage:
        peak, delta = measure_memory(password, target)
        if peak is not None:
            notes.append("memory is a child-process peak-working-set estimate")

    return Measurement(
        algorithm=target.algorithm,
        params=dict(target.params),
        name=target.name,
        samples=len(values),
        warmups=warmups,
        p50_ms=round(_percentile(values, 0.50), 3),
        p95_ms=round(_percentile(values, 0.95), 3),
        p99_ms=round(_percentile(values, 0.99), 3),
        mean_ms=round(mean, 3),
        stdev_ms=round(stdev, 3),
        min_ms=round(values[0], 3),
        max_ms=round(values[-1], 3),
        hashes_per_second=round(1000.0 / mean, 2) if mean > 0 else 0.0,
        concurrency=concurrency,
        concurrent_hashes_per_second=concurrent_throughput,
        memory_peak_mib=peak,
        memory_delta_mib=delta,
        verified=verified,
        masked=masked,
        notes=notes,
    )


def default_targets(policy: Policy | None = None) -> list[BenchmarkTarget]:
    policy = policy or load_policy()
    targets: list[BenchmarkTarget] = []
    for name in ("argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "pbkdf2_sha512"):
        algorithm = policy.algorithm(name)
        if not algorithm:
            continue
        targets.append(BenchmarkTarget(name, dict(algorithm.get("recommended") or {})))
    return targets


def benchmark_targets(
    targets: Iterable[BenchmarkTarget],
    *,
    samples: int = DEFAULT_SAMPLES,
    warmups: int = DEFAULT_WARMUPS,
    concurrency: int = DEFAULT_CONCURRENCY,
    password: str = BENCHMARK_PASSWORD,
    memory: bool = True,
    progress: Any = None,
) -> BenchmarkRun:
    measurements: list[Measurement] = []
    for target in targets:
        if progress:
            progress(f"measuring {target.name}")
        measurements.append(
            measure_target(
                target,
                samples=samples,
                warmups=warmups,
                concurrency=concurrency,
                password=password,
                measure_memory_usage=memory,
            )
        )
    config = {
        "samples": samples,
        "warmups": warmups,
        "concurrency": concurrency,
        "password_bytes": len(password.encode("utf-8")),
        "memory_measurement": memory,
    }
    return BenchmarkRun(
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        tool_version=__version__,
        host=host_metadata(),
        config=config,
        measurements=measurements,
    )


def _try_targets(
    targets: list[BenchmarkTarget],
    latency_budget_ms: float,
    *,
    samples: int,
    concurrency: int,
) -> list[Measurement]:
    results: list[Measurement] = []
    for target in targets:
        measurement = measure_target(
            target,
            samples=samples,
            warmups=1,
            concurrency=concurrency,
            measure_memory_usage=False,
        )
        measurement.notes.append(f"calibration budget {latency_budget_ms:.0f} ms p95")
        results.append(measurement)
    return results


def calibrate(
    *,
    policy: Policy | None = None,
    latency_budget_ms: float = DEFAULT_LATENCY_P95_MS,
    memory_budget_mib: float = DEFAULT_MEMORY_BUDGET_MIB,
    algorithms: Iterable[str] = ("argon2id", "scrypt", "bcrypt", "pbkdf2_sha256"),
    samples: int = 1,
    concurrency: int = 1,
) -> list[Measurement]:
    """Search for the strongest parameters that fit the stated budgets.

    Calibration is deliberately conservative: it measures candidates in order
    of increasing cost and keeps the strongest candidate whose measured p95 is
    within budget. A workload that is not measured on this machine is not
    claimed to fit.
    """

    policy = policy or load_policy()
    selected: list[Measurement] = []
    for algorithm in algorithms:
        candidates: list[BenchmarkTarget] = []
        if algorithm == "bcrypt":
            candidates = [BenchmarkTarget("bcrypt", {"cost": cost}) for cost in (10, 11, 12, 13, 14)]
        elif algorithm.startswith("pbkdf2_"):
            variant = algorithm
            candidates = [
                BenchmarkTarget(variant, {"iterations": iterations})
                for iterations in (100_000, 300_000, 600_000, 1_000_000, 1_500_000, 2_000_000, 3_000_000)
            ]
        elif algorithm == "argon2id":
            memory_kib = max(8192, min(int(memory_budget_mib * 1024), 262144))
            candidates = [
                BenchmarkTarget("argon2id", {"m": memory_kib, "t": t, "p": p})
                for p in (1, 2)
                for t in (2, 3, 4, 5)
            ]
        elif algorithm == "scrypt":
            candidates = [
                BenchmarkTarget("scrypt", {"N": 1 << power, "r": 8, "p": 1})
                for power in range(14, 21)
                if 128 * (1 << power) * 8 <= memory_budget_mib * 1024 * 1024
            ]
        else:
            continue
        measured = _try_targets(candidates, latency_budget_ms, samples=samples, concurrency=concurrency)
        fitting = [item for item in measured if item.verified and item.p95_ms <= latency_budget_ms]
        if fitting:
            best = max(fitting, key=lambda item: (item.p95_ms, json.dumps(item.params, sort_keys=True)))
            best.notes.append("selected as the strongest measured candidate within budget")
            selected.append(best)
        else:
            if measured:
                cheapest = min(measured, key=lambda item: item.p95_ms)
                cheapest.notes.append("no candidate met the latency budget; this is the cheapest measured")
                selected.append(cheapest)
    return selected


def save_run(run: BenchmarkRun, path: str | Path | None = None) -> Path:
    if path is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = profiles_dir() / f"benchmark-{stamp}.json"
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(run.to_dict(), indent=2) + "\n", encoding="utf-8")
    return path


def load_run(path: str | Path) -> BenchmarkRun:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    measurements = [Measurement(**item) for item in data.get("measurements", [])]
    return BenchmarkRun(
        created_at=data.get("created_at", ""),
        tool_version=data.get("tool_version", ""),
        host=data.get("host", {}),
        config=data.get("config", {}),
        measurements=measurements,
        command=data.get("command", "benchmark"),
    )


def summary_table(measurements: Iterable[Measurement]) -> str:
    rows = [
        ("algorithm", "p50 ms", "p95 ms", "hashes/s", "conc. hashes/s", "memory MiB", "verified"),
    ]
    for item in measurements:
        rows.append(
            (
                item.name[:46],
                f"{item.p50_ms:.1f}",
                f"{item.p95_ms:.1f}",
                f"{item.hashes_per_second:.1f}",
                f"{item.concurrent_hashes_per_second:.1f}" if item.concurrent_hashes_per_second else "-",
                f"{item.memory_peak_mib:.1f}" if item.memory_peak_mib is not None else "-",
                "yes" if item.verified else "NO",
            )
        )
    widths = [max(len(row[index]) for row in rows) for index in range(len(rows[0]))]
    return "\n".join("  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)) for row in rows)

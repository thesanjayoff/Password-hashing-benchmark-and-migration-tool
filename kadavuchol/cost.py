"""Attacker cost arithmetic over illustrative, sourced hash rates.

This module never guesses passwords. It converts a stated candidate count and a
reference hash rate into an upper-bound duration and rental cost. Reference rates
are illustrative examples loaded from ``data/attacker_examples.json`` and are
not measurements of the current machine.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import ATTACKER_EXAMPLES_PATH
from .policy import Policy, load_policy

SECONDS_PER_YEAR = 365.25 * 24 * 60 * 60


class CostModelError(ValueError):
    pass


@dataclass
class CostInputs:
    algorithm: str
    params: dict[str, Any]
    guesses: float
    parallel: int = 1
    cost_per_hour_usd: float = 0.5
    configuration: str = ""


@dataclass
class CostEstimate:
    algorithm: str
    configuration: str
    guesses: float
    guesses_per_second: float
    seconds: float
    hours: float
    days: float
    years: float
    accelerator_hours: float
    rental_cost_usd: float
    parallel: int
    source: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["duration"] = humanize_duration(self.seconds)
        return data


@dataclass
class CostReport:
    generated_at: str
    label: str
    assumptions: dict[str, Any] = field(default_factory=dict)
    estimates: list[CostEstimate] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "label": self.label,
            "assumptions": self.assumptions,
            "estimates": [item.to_dict() for item in self.estimates],
            "limitations": self.limitations,
        }


def humanize_duration(seconds: float) -> str:
    if not math.isfinite(seconds):
        return "unbounded"
    if seconds < 1:
        return f"{seconds * 1000:.1f} ms"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 7200:
        return f"{seconds / 60:.1f} minutes"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} hours"
    if seconds < SECONDS_PER_YEAR * 2:
        return f"{seconds / 86400:.1f} days"
    if seconds < SECONDS_PER_YEAR * 1_000_000:
        return f"{seconds / SECONDS_PER_YEAR:.1f} years"
    return f"{seconds / SECONDS_PER_YEAR:.3g} years"


def load_examples(path: str | Path | None = None) -> dict[str, Any]:
    path = Path(path) if path else ATTACKER_EXAMPLES_PATH
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("example_hash_rates_per_second"), list):
        raise CostModelError("attacker examples must contain example_hash_rates_per_second")
    for row in data["example_hash_rates_per_second"]:
        if not isinstance(row, dict) or not row.get("algorithm"):
            raise CostModelError("each attacker example needs an algorithm")
        try:
            rate = float(row.get("guesses_per_second", 0))
        except (TypeError, ValueError) as exc:
            raise CostModelError("attacker rate is not numeric") from exc
        if rate <= 0:
            raise CostModelError("attacker rate must be positive")
    return data


def _configuration(algorithm: str, params: dict[str, Any]) -> str:
    if algorithm == "bcrypt":
        return f"cost {int(params['cost'])}"
    if algorithm in {"pbkdf2_sha256", "pbkdf2_sha512"}:
        return f"{int(params['iterations'])} iterations"
    if algorithm == "argon2id":
        return f"m={int(params['m'])}, t={int(params['t'])}, p={int(params['p'])}"
    if algorithm == "scrypt":
        return f"N={int(params['N'])},r={int(params['r'])},p={int(params['p'])}"
    return "single pass"


def _parse_configuration(algorithm: str, text: str) -> dict[str, int]:
    if algorithm == "bcrypt":
        match = re.search(r"cost\s+(\d+)", text)
        return {"cost": int(match.group(1))} if match else {}
    if algorithm in {"pbkdf2_sha256", "pbkdf2_sha512"}:
        match = re.search(r"(\d+)\s+iterations", text)
        return {"iterations": int(match.group(1))} if match else {}
    if algorithm == "argon2id":
        values = {key: int(value) for key, value in re.findall(r"\b([mtp])=(\d+)", text)}
        return values
    if algorithm == "scrypt":
        values = {key: int(value) for key, value in re.findall(r"\b([Nrp])=(\d+)", text)}
        return values
    return {}


def _rows(data: dict[str, Any], algorithm: str) -> list[dict[str, Any]]:
    return [row for row in data["example_hash_rates_per_second"] if row.get("algorithm") == algorithm]


def reference_rate(algorithm: str, params: dict[str, Any], data: dict[str, Any] | None = None) -> tuple[float, str]:
    """Return a reference rate and source, or explain why no rate applies."""

    data = data or load_examples()
    rows = _rows(data, algorithm)
    if not rows:
        raise CostModelError(f"no illustrative attacker rate for {algorithm!r}")
    wanted = _configuration(algorithm, params)
    wanted_params = _parse_configuration(algorithm, wanted)
    for row in rows:
        row_config = str(row.get("configuration", ""))
        row_params = _parse_configuration(algorithm, row_config)
        if row_config == wanted or (wanted_params and row_params == wanted_params):
            return float(row["guesses_per_second"]), str(row.get("source", "illustrative example"))
    if algorithm in {"md5", "sha1", "sha256", "sha512"}:
        row = rows[0]
        return float(row["guesses_per_second"]), str(row.get("source", "illustrative example"))

    if algorithm == "bcrypt":
        candidates = [row for row in rows if _parse_configuration(algorithm, str(row.get("configuration", ""))).get("cost")]
        base_row = min(candidates, key=lambda row: abs(_parse_configuration(algorithm, str(row["configuration"]))["cost"] - 10)) if candidates else None
        if base_row is not None:
            base = _parse_configuration(algorithm, str(base_row["configuration"]))["cost"]
            rate = float(base_row["guesses_per_second"]) * (2.0 ** (base - int(params["cost"])))
            return rate, f"scaled from illustrative bcrypt cost {base} rate; every +1 cost halves it"
    if algorithm in {"pbkdf2_sha256", "pbkdf2_sha512"}:
        base_row = next((row for row in rows if _parse_configuration(algorithm, str(row.get("configuration", ""))).get("iterations")), None)
        if base_row is not None:
            base = _parse_configuration(algorithm, str(base_row["configuration"]))["iterations"]
            rate = float(base_row["guesses_per_second"]) * (base / int(params["iterations"]))
            return rate, f"scaled linearly from illustrative {base}-iteration rate"
    raise CostModelError(
        f"no illustrative rate for {algorithm} {wanted}; add a sourced row to attacker_examples.json "
        "rather than inventing a scaling rule for a memory-hard function"
    )


def estimate_cost(
    algorithm: str,
    params: dict[str, Any],
    guesses: float,
    *,
    parallel: int = 1,
    cost_per_hour_usd: float | None = None,
    examples: dict[str, Any] | None = None,
) -> CostEstimate:
    if guesses <= 0 or not math.isfinite(guesses):
        raise CostModelError("guesses must be a positive, finite number")
    if parallel < 1:
        raise CostModelError("parallel must be at least 1")
    data = examples or load_examples()
    rate, source = reference_rate(algorithm, params, data)
    if cost_per_hour_usd is None:
        cost_per_hour_usd = float((data.get("attacker") or {}).get("cost_per_hour_usd", 0.5))
    if cost_per_hour_usd < 0:
        raise CostModelError("cost per hour cannot be negative")
    total_rate = rate * parallel
    seconds = guesses / total_rate
    hours = seconds / 3600
    return CostEstimate(
        algorithm=algorithm,
        configuration=_configuration(algorithm, params),
        guesses=float(guesses),
        guesses_per_second=total_rate,
        seconds=seconds,
        hours=hours,
        days=hours / 24,
        years=seconds / SECONDS_PER_YEAR,
        accelerator_hours=hours * parallel,
        rental_cost_usd=hours * parallel * cost_per_hour_usd,
        parallel=parallel,
        source=source,
    )


def compare_algorithms(
    guesses: float,
    *,
    policy: Policy | None = None,
    parallel: int = 1,
    cost_per_hour_usd: float | None = None,
    examples: dict[str, Any] | None = None,
) -> CostReport:
    policy = policy or load_policy()
    data = examples or load_examples()
    estimates: list[CostEstimate] = []
    for algorithm in policy.algorithms:
        params = policy.recommended(algorithm) or {}
        try:
            estimates.append(
                estimate_cost(
                    algorithm,
                    params,
                    guesses,
                    parallel=parallel,
                    cost_per_hour_usd=cost_per_hour_usd,
                    examples=data,
                )
            )
        except CostModelError:
            continue
    estimates.sort(key=lambda item: item.seconds, reverse=True)
    return CostReport(
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        label=str(data.get("label", "illustrative attacker cost")),
        assumptions={
            "guesses": guesses,
            "parallel_accelerators": parallel,
            "cost_per_hour_usd": cost_per_hour_usd
            if cost_per_hour_usd is not None
            else float((data.get("attacker") or {}).get("cost_per_hour_usd", 0.5)),
            "rates": "illustrative reference rates, not measurements of this machine",
            "duration": "upper bound to try every listed candidate once; average time is roughly half",
        },
        estimates=estimates,
        limitations=list(data.get("limitations") or []),
    )


def format_cost_table(report: CostReport) -> str:
    lines = [
        report.label,
        f"Guesses: {report.assumptions.get('guesses')!r}  Parallel: {report.assumptions.get('parallel_accelerators')}",
        "",
        f"{'algorithm':<18} {'configuration':<28} {'rate/sec':>14} {'upper bound':>16} {'rental USD':>12}",
        "-" * 94,
    ]
    for item in report.estimates:
        lines.append(
            f"{item.algorithm:<18} {item.configuration:<28} {item.guesses_per_second:>14,.0f} "
            f"{humanize_duration(item.seconds):>16} {item.rental_cost_usd:>12,.2f}"
        )
    lines.extend(["", "Illustrative reference rates only. This tool does not run a cracking job."])
    return "\n".join(lines)

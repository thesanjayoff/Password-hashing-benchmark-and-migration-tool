"""Constraint-aware recommendation engine.

The output is a ranked set of options with explicit trade-offs, not a single
magic answer. Security order is informed by the bundled policy, while FIPS,
memory, latency, and compatibility constraints can change the ranking. Any
parameter claimed to fit a latency budget must come from a local benchmark;
otherwise the report says the fit is unverified.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from .benchmark import Measurement
from .config import (
    DEFAULT_LATENCY_P95_MS,
    DEFAULT_MEMORY_BUDGET_MIB,
    DEFAULT_PEAK_LOGINS_PER_SECOND,
)
from .policy import Policy, load_policy

SUPPORTED = ("argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "pbkdf2_sha512")


@dataclass
class RecommendationRequest:
    latency_budget_ms: float = DEFAULT_LATENCY_P95_MS
    memory_budget_mib: float = DEFAULT_MEMORY_BUDGET_MIB
    peak_logins_per_second: float = DEFAULT_PEAK_LOGINS_PER_SECOND
    fips_required: bool = False
    long_passwords: bool = True
    legacy_compatibility: bool = False
    allow_non_memory_hard: bool = True
    required_algorithms: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Recommendation:
    algorithm: str
    params: dict[str, Any]
    rank: int
    score: int
    fit: str
    rationale: list[str]
    tradeoffs: list[str]
    citations: list[str]
    measured_p95_ms: float | None = None
    measured_hashes_per_second: float | None = None
    parameter_source: str = "policy"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecommendationReport:
    request: RecommendationRequest
    recommendations: list[Recommendation]
    rejected: list[dict[str, Any]]
    basis: list[str]
    disclaimer: str
    policy_version: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "request": asdict(self.request),
            "policy_version": self.policy_version,
            "recommendations": [item.to_dict() for item in self.recommendations],
            "rejected": self.rejected,
            "basis": self.basis,
            "disclaimer": self.disclaimer,
        }


BASE_SCORES = {
    "argon2id": 100,
    "scrypt": 88,
    "bcrypt": 72,
    "pbkdf2_sha256": 62,
    "pbkdf2_sha512": 60,
}


def _find_measurement(
    measurements: Iterable[Measurement] | None, algorithm: str, budget_ms: float
) -> Measurement | None:
    if not measurements:
        return None
    verified = [item for item in measurements if item.algorithm == algorithm and item.verified]
    eligible = [item for item in verified if item.p95_ms <= budget_ms]
    if eligible:
        return max(eligible, key=lambda item: (item.p95_ms, json.dumps(item.params, sort_keys=True)))
    if verified:
        return min(verified, key=lambda item: (item.p95_ms, json.dumps(item.params, sort_keys=True)))
    return None


def _policy_params(policy: Policy, algorithm: str, request: RecommendationRequest) -> dict[str, Any] | None:
    spec = policy.algorithm(algorithm)
    if not spec:
        return None
    params = dict(spec.get("recommended") or {})
    minimum = dict(spec.get("minimum") or {})
    if algorithm == "argon2id":
        if request.memory_budget_mib * 1024 < minimum.get("m", 0):
            return None
        budget_kib = int(request.memory_budget_mib * 1024)
        if params.get("m", 0) > budget_kib:
            params["m"] = budget_kib
        return params
    if algorithm == "scrypt":
        needed = 128 * params.get("N", 0) * params.get("r", 0) / (1024 * 1024)
        if needed > request.memory_budget_mib:
            candidates = [
                power for power in range(14, 21) if 128 * (1 << power) * params.get("r", 8) / (1024 * 1024) <= request.memory_budget_mib
            ]
            if not candidates:
                return None
            params["N"] = 1 << candidates[-1]
            if params["N"] < minimum.get("N", 0):
                return None
        return params
    return params


def _add(
    recommendations: list[Recommendation],
    rejected: list[dict[str, Any]],
    *,
    algorithm: str,
    params: dict[str, Any] | None,
    request: RecommendationRequest,
    policy: Policy,
    measured: Measurement | None,
    score_adjustment: int,
    rationale: list[str],
    tradeoffs: list[str],
) -> None:
    if params is None:
        rejected.append({"algorithm": algorithm, "reason": "no parameters fit the stated memory budget"})
        return
    if request.fips_required and algorithm in {"argon2id", "scrypt", "bcrypt"}:
        rejected.append(
            {
                "algorithm": algorithm,
                "reason": "not a FIPS-approved password hashing construction; request approached PBKDF2",
            }
        )
        return
    if request.required_algorithms and algorithm not in request.required_algorithms:
        rejected.append({"algorithm": algorithm, "reason": "not in the operator's required algorithm list"})
        return
    score = BASE_SCORES[algorithm] + score_adjustment
    if measured and measured.p95_ms <= request.latency_budget_ms:
        fit = "measured within budget"
    elif measured:
        fit = f"measured p95 {measured.p95_ms:.0f} ms exceeds the {request.latency_budget_ms:.0f} ms budget"
    else:
        fit = "policy default; latency not verified on this host"
    citations = policy.citations(algorithm)
    recommendations.append(
        Recommendation(
            algorithm=algorithm,
            params=params,
            rank=0,
            score=score,
            fit=fit,
            rationale=list(rationale),
            tradeoffs=list(tradeoffs),
            citations=citations,
            measured_p95_ms=measured.p95_ms if measured else None,
            measured_hashes_per_second=measured.hashes_per_second if measured else None,
            parameter_source="measured" if measured else "policy",
        )
    )


def recommend(
    request: RecommendationRequest | None = None,
    *,
    policy: Policy | None = None,
    measurements: Iterable[Measurement] | None = None,
) -> RecommendationReport:
    request = request or RecommendationRequest()
    policy = policy or load_policy()
    basis = [
        "Security order follows the bundled, cited policy; no universal winner is assumed.",
        f"Latency target is p95 <= {request.latency_budget_ms:.0f} ms.",
        f"Peak login rate is {request.peak_logins_per_second:.1f}/s; size workers from measured throughput.",
        f"Memory budget is {request.memory_budget_mib:.0f} MiB per concurrent hash.",
    ]
    if request.fips_required:
        basis.append("FIPS was requested: only PBKDF2 is offered, and the deploying organization must validate its module.")
    recommendations: list[Recommendation] = []
    rejected: list[dict[str, Any]] = []

    argon_measured = _find_measurement(measurements, "argon2id", request.latency_budget_ms)
    _add(
        recommendations,
        rejected,
        algorithm="argon2id",
        params=(argon_measured.params if argon_measured else _policy_params(policy, "argon2id", request)),
        request=request,
        policy=policy,
        measured=argon_measured,
        score_adjustment=6 if request.long_passwords else 0,
        rationale=[
            "memory-hard and side-channel resistant when implemented with a maintained library",
            "no 72-byte truncation, so long passphrases stay effective",
            "RFC 9106 and OWASP first choice for new password storage",
        ],
        tradeoffs=[
            "needs more memory per concurrent login than PBKDF2 or bcrypt",
            "library support is weaker on some legacy platforms",
        ],
    )

    scrypt_measured = _find_measurement(measurements, "scrypt", request.latency_budget_ms)
    _add(
        recommendations,
        rejected,
        algorithm="scrypt",
        params=(scrypt_measured.params if scrypt_measured else _policy_params(policy, "scrypt", request)),
        request=request,
        policy=policy,
        measured=scrypt_measured,
        score_adjustment=2,
        rationale=[
            "memory-hard with a long public review history",
            "RFC 7914 defines the construction and test vectors",
            "useful where Argon2id is unavailable but scrypt is present",
        ],
        tradeoffs=[
            "parameter choices are easier to get wrong than Argon2id defaults",
            "not a FIPS-approved password hashing construction",
        ],
    )

    bcrypt_measured = _find_measurement(measurements, "bcrypt", request.latency_budget_ms)
    bcrypt_score = -6 if request.long_passwords else 0
    _add(
        recommendations,
        rejected,
        algorithm="bcrypt",
        params=(bcrypt_measured.params if bcrypt_measured else _policy_params(policy, "bcrypt", request)),
        request=request,
        policy=policy,
        measured=bcrypt_measured,
        score_adjustment=bcrypt_score,
        rationale=[
            "mature, widely deployed, and easy to operate",
            "constant-cost tuning is simple (one cost parameter)",
        ],
        tradeoffs=[
            "silently truncates passwords at 72 bytes",
            "not memory-hard and not a FIPS-approved password hash",
            "use only for compatibility or where memory is tightly constrained",
        ],
    )

    for algorithm in ("pbkdf2_sha256", "pbkdf2_sha512"):
        measured = _find_measurement(measurements, algorithm, request.latency_budget_ms)
        _add(
            recommendations,
            rejected,
            algorithm=algorithm,
            params=(measured.params if measured else _policy_params(policy, algorithm, request)),
            request=request,
            policy=policy,
            measured=measured,
            score_adjustment=20 if request.fips_required else 0,
            rationale=[
                "FIPS-approved HMAC construction when implemented in a validated module",
                "available in the Python standard library and most runtimes",
                "preferable when compliance requires an approved primitive",
            ],
            tradeoffs=[
                "not memory-hard, so GPUs retain an advantage",
                "requires a much higher iteration count than a memory-hard hash",
                "SHA-1 PBKDF2 is not offered for new storage",
            ],
        )

    if not request.allow_non_memory_hard:
        recommendations = [item for item in recommendations if item.algorithm in {"argon2id", "scrypt"}]
        rejected.append(
            {
                "algorithm": "bcrypt/pbkdf2",
                "reason": "operator disallowed non-memory-hard algorithms",
            }
        )

    recommendations.sort(key=lambda item: (-item.score, item.measured_p95_ms or 10**9))
    for index, item in enumerate(recommendations, start=1):
        item.rank = index
    if not recommendations:
        rejected.append(
            {
                "algorithm": "all",
                "reason": "no candidate satisfies every constraint; relax memory, FIPS, or compatibility requirements",
            }
        )
    disclaimer = (
        "These are engineering trade-offs, not a security guarantee. Measure on the deployment host, "
        "keep the chosen parameters under review, and migrate hashes with zero login failures."
    )
    return RecommendationReport(
        request=request,
        recommendations=recommendations,
        rejected=rejected,
        basis=basis,
        disclaimer=disclaimer,
        policy_version=policy.version,
    )


def format_report(report: RecommendationReport) -> str:
    lines = [
        f"Recommendation basis (policy {report.policy_version})",
        *[f"- {item}" for item in report.basis],
        "",
        "Ranked options",
    ]
    for item in report.recommendations:
        params = ", ".join(f"{key}={value}" for key, value in sorted(item.params.items()))
        lines.append(f"{item.rank}. {item.algorithm} ({params}) score={item.score} [{item.fit}]")
        lines.extend(f"   + {reason}" for reason in item.rationale)
        lines.extend(f"   ! {reason}" for reason in item.tradeoffs)
        if item.citations:
            lines.append(f"   citations: {', '.join(item.citations)}")
    if report.rejected:
        lines.append("")
        lines.append("Rejected or constrained")
        lines.extend(f"- {item['algorithm']}: {item['reason']}" for item in report.rejected)
    lines.extend(["", report.disclaimer])
    return "\n".join(lines)

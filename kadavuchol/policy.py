"""Versioned, source-attributed policy data with organization overrides."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from .config import DEFAULT_POLICY_PATH, DEFAULT_STALE_POLICY_DAYS


class PolicyError(ValueError):
    pass


REQUIRED_ALGORITHMS = ("argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "pbkdf2_sha512")


def _parse_date(value: str | date | None) -> date | None:
    if value is None:
        return None
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


@dataclass
class Policy:
    data: dict[str, Any]
    path: Path | None = None
    overrides: dict[str, Any] = field(default_factory=dict)
    loaded_at: datetime = field(default_factory=datetime.utcnow)

    @property
    def version(self) -> str:
        return str(self.data.get("policy_version", "unknown"))

    @property
    def schema_version(self) -> int:
        return int(self.data.get("schema_version", 1))

    @property
    def generated_at(self) -> date | None:
        return _parse_date(self.data.get("generated_at"))

    @property
    def review_due(self) -> date | None:
        return _parse_date(self.data.get("review_due"))

    @property
    def stale_after_days(self) -> int:
        return int(self.data.get("stale_after_days", DEFAULT_STALE_POLICY_DAYS))

    @property
    def sources(self) -> list[dict[str, Any]]:
        return list(self.data.get("sources", []))

    @property
    def algorithms(self) -> dict[str, Any]:
        return dict(self.data.get("algorithms", {}))

    @property
    def pepper(self) -> dict[str, Any]:
        return dict(self.data.get("pepper", {}))

    @property
    def password_policy(self) -> dict[str, Any]:
        return dict(self.data.get("password_policy", {}))

    @property
    def legacy(self) -> dict[str, Any]:
        return dict(self.data.get("legacy", {}))

    def source_by_id(self, source_id: str) -> dict[str, Any] | None:
        for source in self.sources:
            if source.get("id") == source_id:
                return source
        return None

    def citations(self, algorithm: str | None = None) -> list[str]:
        ids = ["owasp-password-storage"]
        if algorithm == "argon2id":
            ids.append("rfc9106")
        if algorithm == "scrypt":
            ids.append("rfc7914")
        if algorithm and algorithm.startswith("pbkdf2"):
            ids.append("nist-sp-800-132")
        out = []
        for source_id in ids:
            source = self.source_by_id(source_id)
            if source:
                out.append(f"{source['title']} ({source.get('version', '')}; {source.get('date', '')})")
        return out

    def algorithm(self, name: str) -> dict[str, Any] | None:
        return self.algorithms.get(name)

    def minimum(self, name: str) -> dict[str, Any] | None:
        algo = self.algorithm(name)
        return dict(algo.get("minimum") or {}) if algo else None

    def recommended(self, name: str) -> dict[str, Any] | None:
        algo = self.algorithm(name)
        return dict(algo.get("recommended") or {}) if algo else None

    def fips_algorithms(self) -> list[str]:
        return [name for name, algo in self.algorithms.items() if algo.get("fips_140")]

    def stale_info(self, today: date | None = None) -> dict[str, Any]:
        today = today or date.today()
        reasons: list[str] = []
        age_days = (today - self.generated_at).days if self.generated_at else None
        due_days = (self.review_due - today).days if self.review_due else None
        if age_days is None:
            reasons.append("policy has no generated_at date")
        elif age_days > self.stale_after_days:
            reasons.append(f"policy is {age_days} days old (limit {self.stale_after_days})")
        if due_days is not None and due_days < 0:
            reasons.append(f"policy review date passed {abs(due_days)} days ago")
        if self.overrides:
            reasons.append("organization overrides are active; review them against the baseline")
        return {
            "stale": bool(reasons),
            "reasons": reasons,
            "age_days": age_days,
            "days_until_review": due_days,
            "review_due": self.review_due.isoformat() if self.review_due else None,
            "stale_after_days": self.stale_after_days,
        }

    def to_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self.data)

    def export(self, path: str | Path) -> Path:
        path = Path(path)
        path.write_text(json.dumps(self.data, indent=2) + "\n", encoding="utf-8")
        return path


def validate_policy_dict(data: dict[str, Any]) -> None:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    for key in ("schema_version", "policy_version", "generated_at", "sources", "algorithms"):
        if key not in data:
            raise PolicyError(f"policy is missing required key: {key}")
    if int(data.get("schema_version", 0)) != 1:
        raise PolicyError(f"unsupported policy schema version: {data.get('schema_version')}")
    if not isinstance(data.get("sources"), list) or not data["sources"]:
        raise PolicyError("policy must include at least one source")
    for source in data["sources"]:
        for key in ("id", "title", "url", "version", "date"):
            if not source.get(key):
                raise PolicyError(f"source is missing {key}: {source}")
    algorithms = data.get("algorithms")
    if not isinstance(algorithms, dict):
        raise PolicyError("algorithms must be an object")
    for name in REQUIRED_ALGORITHMS:
        if name not in algorithms:
            raise PolicyError(f"policy is missing algorithm: {name}")
        algo = algorithms[name]
        if "minimum" not in algo:
            raise PolicyError(f"algorithm {name} is missing a minimum")
        if not isinstance(algo.get("minimum"), dict):
            raise PolicyError(f"algorithm {name} minimum must be an object")
    if _parse_date(data.get("generated_at")) is None:
        raise PolicyError("generated_at must be an ISO date")


def _load_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"policy file is not valid JSON: {exc}") from exc


def load_policy(
    path: str | Path | None = None,
    overrides_path: str | Path | None = None,
    today: date | None = None,
) -> Policy:
    base_path = Path(path) if path else DEFAULT_POLICY_PATH
    data = _load_json(base_path)
    validate_policy_dict(data)
    overrides: dict[str, Any] = {}
    if overrides_path:
        overrides = _load_json(Path(overrides_path))
        if not isinstance(overrides, dict):
            raise PolicyError("organization policy must be a JSON object")
        allowed = {"algorithms", "legacy", "pepper", "password_policy", "recommendation_defaults", "stale_after_days", "sources"}
        unknown = set(overrides) - allowed
        if unknown:
            raise PolicyError(f"organization policy has unsupported keys: {sorted(unknown)}")
        if "algorithms" in overrides:
            for name, algo in overrides["algorithms"].items():
                if name not in data["algorithms"]:
                    raise PolicyError(f"organization policy overrides unknown algorithm: {name}")
                if not isinstance(algo, dict):
                    raise PolicyError(f"override for {name} must be an object")
        data = _deep_merge(data, overrides)
        data["policy_version"] = f"{data.get('policy_version', 'unknown')}+org"
        data.setdefault("sources", []).append(
            {
                "id": "organization-policy",
                "title": "Organization-supplied policy overrides",
                "url": "file",
                "version": "local",
                "date": (today or date.today()).isoformat(),
                "used_for": "local minimums and recommendations",
            }
        )
    validate_policy_dict(data)
    policy = Policy(data=data, path=base_path, overrides=overrides)
    policy.stale_info(today)
    return policy


def policy_warnings(policy: Policy, today: date | None = None) -> list[str]:
    today = today or date.today()
    warnings: list[str] = []
    info = policy.stale_info(today)
    warnings.extend(info["reasons"])
    if policy.password_policy.get("source") != "nist-sp-800-63b":
        warnings.append("password policy is not linked to NIST SP 800-63B")
    return warnings


def suggested_review_date(days: int = DEFAULT_STALE_POLICY_DAYS, today: date | None = None) -> str:
    today = today or date.today()
    return (today + timedelta(days=days)).isoformat()

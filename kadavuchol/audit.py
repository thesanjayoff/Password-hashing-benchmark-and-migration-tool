"""Read-only audit of a password-hash dump.

The audit never runs a password guess, never needs a password, and never places
a full stored hash in its output. It classifies formats, parameter strength, and
migration need, then reports aggregate counts. Restricted mode (the default)
also suppresses masked samples.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import secrets
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import __version__
from .config import DEFAULT_AUDIT_ROW_LIMIT
from .formats import HashInfo, detect, format_group
from .policy import Policy, load_policy
from .verify import needs_rehash_reasons

AUTO_COLUMNS = (
    "password_hash",
    "passwordhash",
    "encrypted_password",
    "user_pass",
    "pass",
    "password",
    "hash",
    "pwd",
    "password_digest",
)
AUTO_ID_COLUMNS = ("id", "user_id", "uid", "username", "email", "login")

MIGRATION_TARGET = {
    "argon2id": "keep (verify parameters at next review)",
    "scrypt": "keep or move to Argon2id",
    "bcrypt": "move to Argon2id; bcrypt_sha256 if 72-byte truncation is a concern",
    "pbkdf2_sha256": "keep if FIPS-bound, otherwise consider Argon2id",
    "pbkdf2_sha512": "keep if FIPS-bound, otherwise consider Argon2id",
    "drupal7": "move to Argon2id",
    "phpass": "move to Argon2id",
    "md5crypt": "move to Argon2id",
    "sha256crypt": "move to Argon2id",
    "sha512crypt": "move to Argon2id",
    "mysql_old": "move to Argon2id",
    "mysql_new": "move to Argon2id",
    "django_md5": "move to Argon2id",
    "django_sha1": "move to Argon2id",
    "django_unsalted_md5": "treat as leaked-equivalent; force a reset where possible",
    "django_unsalted_sha1": "treat as leaked-equivalent; force a reset where possible",
    "unsalted_md5": "treat as leaked-equivalent; force a reset where possible",
    "unsalted_sha1": "treat as leaked-equivalent; force a reset where possible",
    "plaintext_suspected": "incident response: force reset and remove the column",
}


@dataclass
class AuditOptions:
    column: str | None = None
    id_column: str | None = None
    fmt: str = "auto"
    delimiter: str | None = None
    encoding: str = "utf-8-sig"
    row_limit: int = DEFAULT_AUDIT_ROW_LIMIT
    restricted: bool = True
    sample_limit_per_scheme: int = 3
    track_duplicates: bool = True


@dataclass
class AuditReport:
    source: dict[str, Any]
    options: dict[str, Any]
    created_at: str
    tool_version: str
    policy_version: str
    rows_scanned: int
    rows_skipped: int
    by_scheme: dict[str, int]
    by_group: dict[str, int]
    by_risk: dict[str, int]
    by_algorithm: dict[str, int]
    rehash_required: int
    rehash_reasons: dict[str, int]
    malformed: int
    plaintext_suspected: int
    unsupported: int
    duplicate_hashes: int
    samples: dict[str, list[str]]
    migration_targets: dict[str, str]
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _open_text(path: Path, encoding: str):
    return path.open("r", encoding=encoding, errors="replace", newline="")


def _detect_format(path: Path, fmt: str) -> str:
    if fmt != "auto":
        return fmt.lower()
    suffix = path.suffix.lower()
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    if suffix == ".json":
        return "json"
    if suffix in {".tsv", ".tab"}:
        return "tsv"
    return "csv"


def _choose_column(fieldnames: list[str] | None, requested: str | None, path: Path) -> str:
    if requested:
        if fieldnames and requested not in fieldnames:
            raise ValueError(f"column {requested!r} not found in {path.name}; available: {fieldnames}")
        return requested
    if not fieldnames:
        raise ValueError("input has no header row; use --column")
    lowered = {name.lower().strip(): name for name in fieldnames}
    for candidate in AUTO_COLUMNS:
        if candidate in lowered:
            return lowered[candidate]
    raise ValueError(f"could not find a password-hash column in {path.name}; use --column")


def _choose_id_column(fieldnames: list[str] | None, requested: str | None) -> str | None:
    if requested:
        return requested
    if not fieldnames:
        return None
    lowered = {name.lower().strip(): name for name in fieldnames}
    for candidate in AUTO_ID_COLUMNS:
        if candidate in lowered:
            return lowered[candidate]
    return None


def iter_records(
    path: str | Path,
    options: AuditOptions,
) -> Iterator[tuple[str, str | None]]:
    """Yield (hash_value, identifier) pairs without loading the whole file."""

    path = Path(path)
    fmt = _detect_format(path, options.fmt)
    if fmt in {"csv", "tsv"}:
        delimiter = options.delimiter or ("\t" if fmt == "tsv" else ",")
        with _open_text(path, options.encoding) as handle:
            reader = csv.DictReader(handle, delimiter=delimiter)
            fieldnames = reader.fieldnames
            column = _choose_column(fieldnames, options.column, path)
            id_column = _choose_id_column(fieldnames, options.id_column)
            for index, row in enumerate(reader):
                if index >= options.row_limit:
                    break
                value = row.get(column)
                if value is None:
                    continue
                yield value, (row.get(id_column) if id_column else None)
        return

    if fmt == "jsonl":
        with _open_text(path, options.encoding) as handle:
            first = None
            for index, line in enumerate(handle):
                if index >= options.row_limit:
                    break
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if first is None:
                    if not isinstance(obj, dict):
                        raise ValueError("JSONL rows must be objects")
                    first = list(obj)
                column = _choose_column(first, options.column, path)
                id_column = _choose_id_column(first, options.id_column)
                yield obj.get(column), (obj.get(id_column) if id_column else None)
        return

    if fmt == "json":
        data = json.loads(path.read_text(encoding=options.encoding, errors="replace"))
        if isinstance(data, dict):
            for key in ("users", "records", "rows", "data"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
        if not isinstance(data, list):
            raise ValueError("JSON input must be an array or contain a users/records/rows/data array")
        fieldnames = list(data[0]) if data and isinstance(data[0], dict) else []
        column = _choose_column(fieldnames, options.column, path)
        id_column = _choose_id_column(fieldnames, options.id_column)
        for obj in data[: options.row_limit]:
            if not isinstance(obj, dict):
                raise ValueError("JSON rows must be objects")
            yield obj.get(column), (obj.get(id_column) if id_column else None)
        return

    raise ValueError(f"unsupported audit input format: {fmt}")


def _fingerprint(value: str, key: bytes) -> bytes:
    return hmac.new(key, value.encode("utf-8", "replace"), hashlib.sha256).digest()[:16]


def audit_values(
    values: Iterable[str],
    *,
    policy: Policy | None = None,
    options: AuditOptions | None = None,
    source_label: str = "in-memory",
) -> AuditReport:
    policy = policy or load_policy()
    options = options or AuditOptions()
    scheme_counts: Counter[str] = Counter()
    group_counts: Counter[str] = Counter()
    risk_counts: Counter[str] = Counter()
    algorithm_counts: Counter[str] = Counter()
    reason_counts: Counter[str] = Counter()
    samples: dict[str, list[str]] = {}
    seen: set[bytes] = set()
    duplicate_key = secrets.token_bytes(16)
    duplicate_count = 0
    rows = 0
    skipped = 0
    rehash = 0
    malformed = 0
    plaintext = 0
    unsupported = 0

    for value in values:
        rows += 1
        if value is None:
            skipped += 1
            continue
        info = detect(str(value), allow_plaintext=True)
        scheme_counts[info.scheme] += 1
        group_counts[format_group(info)] += 1
        risk_counts[info.risk] += 1
        algorithm_counts[info.algorithm] += 1
        if info.malformed:
            malformed += 1
        if info.scheme in {"plaintext_suspected", "unknown_text"}:
            unsupported += 1
        if info.scheme == "plaintext_suspected":
            plaintext += 1
        flagged, reasons = needs_rehash_reasons(info, policy)
        if flagged:
            rehash += 1
            for reason in reasons:
                reason_counts[reason] += 1
        if options.track_duplicates and info.raw:
            key = _fingerprint(info.raw, duplicate_key)
            if key in seen:
                duplicate_count += 1
            elif len(seen) < 2_000_000:
                seen.add(key)
        if not options.restricted and info.raw:
            bucket = samples.setdefault(info.scheme, [])
            if len(bucket) < options.sample_limit_per_scheme:
                bucket.append(info.masked())

    migration: dict[str, str] = {}
    for scheme, _count in scheme_counts.most_common():
        migration[scheme] = MIGRATION_TARGET.get(scheme, "review format and migrate to a memory-hard hash")
    warnings: list[str] = []
    if plaintext:
        warnings.append("plaintext-suspected values were found; treat the dump as an incident")
    if scheme_counts.get("unsalted_md5") or scheme_counts.get("django_unsalted_md5"):
        warnings.append("unsalted MD5 values are effectively precomputed; force password resets")
    if unsupported:
        warnings.append("unrecognised or plaintext-like values were found; inspect them under change control")
    if options.track_duplicates and duplicate_count and len(seen) >= 2_000_000:
        warnings.append("duplicate tracking was capped at 2,000,000 distinct values")
    notes = [
        "No password guesses were attempted and no full stored hash is included in this report.",
        "Rows are classified independently; a row marked keep may still need rehashing if policy changes.",
    ]
    return AuditReport(
        source={
            "label": source_label,
            "format": options.fmt,
            "column": options.column,
            "restricted": options.restricted,
        },
        options=asdict(options),
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        tool_version=__version__,
        policy_version=policy.version,
        rows_scanned=rows,
        rows_skipped=skipped,
        by_scheme=dict(scheme_counts.most_common()),
        by_group=dict(group_counts.most_common()),
        by_risk=dict(risk_counts.most_common()),
        by_algorithm=dict(algorithm_counts.most_common()),
        rehash_required=rehash,
        rehash_reasons=dict(reason_counts.most_common()),
        malformed=malformed,
        plaintext_suspected=plaintext,
        unsupported=unsupported,
        duplicate_hashes=duplicate_count,
        samples=samples,
        migration_targets=migration,
        warnings=warnings,
        notes=notes,
    )


def audit_file(path: str | Path, options: AuditOptions | None = None, policy: Policy | None = None) -> AuditReport:
    options = options or AuditOptions()
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)
    return audit_values(
        (value for value, _identifier in iter_records(path, options)),
        policy=policy,
        options=options,
        source_label=path.name,
    )


def format_audit(report: AuditReport) -> str:
    lines = [
        f"Audit of {report.source.get('label')} ({report.rows_scanned} rows, policy {report.policy_version})",
        f"restricted: {report.source.get('restricted')}  rehash required: {report.rehash_required}/{report.rows_scanned}",
        "",
        "Formats",
    ]
    for scheme, count in report.by_scheme.items():
        lines.append(f"- {scheme}: {count}")
    lines.extend(["", "Risk"])
    for risk, count in report.by_risk.items():
        lines.append(f"- {risk}: {count}")
    lines.extend(["", "Migration targets"])
    for scheme, target in report.migration_targets.items():
        lines.append(f"- {scheme}: {target}")
    if report.rehash_reasons:
        lines.extend(["", "Rehash reasons"])
        for reason, count in report.rehash_reasons.items():
            lines.append(f"- {reason}: {count}")
    if report.warnings:
        lines.extend(["", "Warnings"])
        lines.extend(f"- {warning}" for warning in report.warnings)
    lines.extend(["", "Notes"])
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines)

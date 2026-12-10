"""Password-hash migration primitives.

Two migration styles are supported:

* Lazy upgrade: verify the old hash, and only after a successful login replace
  it with a new hash. This is the only migration that can rehash an unknown
  password without asking the user to reset it.
* Staged column migration: copy or rehash rows into a new column while the old
  column stays readable, then cut over and keep the backup for rollback.

Bulk rehashing requires a password column. That is intentionally guarded because
production password columns are not supposed to exist. Passwords are never
written to logs or backups, and backups are created with restrictive
permissions. A backup of hashes is itself sensitive.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from .config import state_dir
from .formats import detect
from .hashing import HashError, hash_password
from .policy import Policy, load_policy
from .verify import verify_password, needs_rehash

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


class MigrationError(ValueError):
    pass


@dataclass
class LazyUpgradeResult:
    verified: bool
    upgraded: bool
    encoded: str
    previous_scheme: str
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "upgraded": self.upgraded,
            "previous_scheme": self.previous_scheme,
            "reason": self.reason,
        }


def verify_and_upgrade(
    password: str,
    stored: str,
    *,
    target_algorithm: str = "argon2id",
    target_params: dict[str, Any] | None = None,
    policy: Policy | None = None,
    pepper_store: Any = None,
    require_pepper: bool = False,
    upgrade_any: bool = False,
) -> LazyUpgradeResult:
    """Verify an old hash and return a replacement only when it is safe."""

    policy = policy or load_policy()
    result = verify_password(password, stored, pepper_store=pepper_store, allow_plaintext=False)
    if not result.ok:
        return LazyUpgradeResult(False, False, stored, result.scheme, "verification failed; hash unchanged")
    forced = upgrade_any and detect(stored).scheme != target_algorithm
    flagged = forced or needs_rehash(stored, policy, pepper_store=pepper_store, require_pepper=require_pepper)
    if not flagged:
        return LazyUpgradeResult(True, False, stored, result.scheme, "hash already meets policy")
    try:
        replacement = hash_password(
            password,
            target_algorithm,
            target_params,
            pepper_store=pepper_store,
        )
    except HashError as exc:
        return LazyUpgradeResult(True, False, stored, result.scheme, f"rehash refused: {exc}")
    check = verify_password(password, replacement, pepper_store=pepper_store)
    if not check.ok:
        return LazyUpgradeResult(True, False, stored, result.scheme, "rehash self-check failed; hash unchanged")
    return LazyUpgradeResult(True, True, replacement, result.scheme, "upgraded after a successful verification")


@dataclass
class MigrationStats:
    scanned: int = 0
    changed: int = 0
    skipped: int = 0
    failed: int = 0
    batches: int = 0
    started_at: str = ""
    finished_at: str = ""
    elapsed_seconds: float = 0.0
    dry_run: bool = False
    backup_path: str | None = None
    mode: str = "rehash"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DbMigrationConfig:
    url: str
    table: str
    id_column: str
    hash_column: str
    target_column: str
    target_algorithm: str = "argon2id"
    target_params: dict[str, Any] | None = None
    password_column: str | None = None
    batch_size: int = 500
    limit: int | None = None
    dry_run: bool = False
    backup_path: str | None = None
    allow_password_column: bool = False
    in_place: bool = False
    mode: str = "rehash"
    track_ids: bool = False
    progress: Callable[[str], None] | None = None

    def validate(self) -> None:
        for name in (self.table, self.id_column, self.hash_column, self.target_column):
            if not IDENTIFIER_RE.match(name):
                raise MigrationError(f"unsafe or invalid SQL identifier: {name!r}")
        if self.password_column and not IDENTIFIER_RE.match(self.password_column):
            raise MigrationError("unsafe or invalid password column identifier")
        if self.mode not in {"rehash", "copy"}:
            raise MigrationError("mode must be 'rehash' or 'copy'")
        if self.mode == "rehash":
            if not self.password_column:
                raise MigrationError(
                    "bulk rehash needs a password column; use lazy login upgrade for production data without plaintext"
                )
            if not self.allow_password_column:
                raise MigrationError("password columns are refused unless --allow-password-column is explicit")
            if not self.target_params and self.target_algorithm in {"argon2id", "scrypt", "bcrypt"}:
                pass
        if self.target_column == self.hash_column and not self.in_place:
            raise MigrationError("in-place migration requires --in-place; prefer a staged target column")
        if self.mode == "copy" and self.target_column == self.hash_column:
            raise MigrationError("copy mode needs a distinct target column")
        if self.batch_size < 1 or self.batch_size > 100_000:
            raise MigrationError("batch size must be between 1 and 100000")


def _connect(url: str):
    try:
        from sqlalchemy import create_engine
    except ImportError as exc:
        raise MigrationError("SQLAlchemy is required for database migration") from exc
    return create_engine(url, future=True)


def _reflect(config: DbMigrationConfig):
    from sqlalchemy import MetaData, Table

    engine = _connect(config.url)
    metadata = MetaData()
    table = Table(config.table, metadata, autoload_with=engine)
    for name in {config.id_column, config.hash_column, config.target_column}:
        if name not in table.c:
            raise MigrationError(f"column not found: {name}")
    if config.password_column and config.password_column not in table.c:
        raise MigrationError(f"password column not found: {config.password_column}")
    return engine, table


def _write_backup(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise MigrationError(f"refusing to overwrite existing backup: {path}")
    count = 0
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")
            count += 1
    if os.name == "posix":
        os.chmod(path, 0o600)
    return count


def run_database_migration(config: DbMigrationConfig, policy: Policy | None = None) -> MigrationStats:
    config.validate()
    policy = policy or load_policy()
    engine, table = _reflect(config)
    started = time.perf_counter()
    stats = MigrationStats(
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        dry_run=config.dry_run,
        mode=config.mode,
    )
    from sqlalchemy import bindparam, select, update

    columns = [table.c[config.id_column], table.c[config.hash_column]]
    if config.target_column != config.hash_column:
        columns.append(table.c[config.target_column])
    if config.mode == "rehash":
        columns.append(table.c[config.password_column])
    stmt = select(*columns)
    if config.limit:
        stmt = stmt.limit(config.limit)
    stmt = stmt.order_by(table.c[config.id_column])

    if not config.dry_run:
        backup_path = Path(config.backup_path) if config.backup_path else (
            state_dir() / f"migration-{config.table}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.jsonl"
        )
        # Back up the column that will be modified. Passwords never go here.
        backup_stmt = select(table.c[config.id_column], table.c[config.target_column]).order_by(
            table.c[config.id_column]
        )
        if config.limit:
            backup_stmt = backup_stmt.limit(config.limit)
        backup_rows = []
        with engine.connect() as conn:
            result = conn.execution_options(stream_results=True).execute(backup_stmt)
            for row in result:
                backup_rows.append({config.id_column: row[0], config.target_column: row[1]})
        if config.target_column == config.hash_column:
            _write_backup(backup_path, [
                {config.id_column: row[config.id_column], config.hash_column: row[config.target_column]}
                for row in backup_rows
            ])
        else:
            _write_backup(backup_path, backup_rows)
        stats.backup_path = str(backup_path)
        stats.notes.append("backup contains full hash values and must be protected")

    update_stmt = (
        update(table)
        .where(table.c[config.id_column] == bindparam("b_id"))
        .values({config.target_column: bindparam("b_hash")})
    )
    pending: list[dict[str, Any]] = []
    with engine.begin() as conn:
        result = conn.execution_options(stream_results=True).execute(stmt)
        for row in result.partitions(config.batch_size):
            stats.batches += 1
            for record in row:
                mapping = record._mapping
                identifier = mapping[config.id_column]
                stored = mapping[config.hash_column]
                password = mapping[config.password_column] if config.mode == "rehash" else None
                stats.scanned += 1
                if stored is None or stored == "":
                    stats.skipped += 1
                    continue
                existing = stored if config.target_column == config.hash_column else mapping.get(config.target_column)
                if config.mode == "copy" and existing == stored:
                    stats.skipped += 1
                    continue
                if config.mode == "rehash" and existing:
                    existing_info = detect(str(existing))
                    if existing_info.scheme == config.target_algorithm and not needs_rehash(str(existing), policy):
                        stats.skipped += 1
                        continue
                if config.mode == "rehash":
                    upgrade = verify_and_upgrade(
                        str(password) if password is not None else "",
                        str(stored),
                        target_algorithm=config.target_algorithm,
                        target_params=config.target_params,
                        policy=policy,
                    )
                    if not upgrade.verified:
                        stats.failed += 1
                        if config.progress:
                            suffix = f" at {identifier!r}" if config.track_ids else ""
                            config.progress(f"row failed verification{suffix}; hash unchanged")
                        continue
                    if not upgrade.upgraded:
                        stats.skipped += 1
                        continue
                    new_hash = upgrade.encoded
                else:
                    new_hash = str(stored)
                    if needs_rehash(stored, policy) is False and config.target_column == config.hash_column:
                        stats.skipped += 1
                        continue
                pending.append({"b_id": identifier, "b_hash": new_hash})
                stats.changed += 1
                if len(pending) >= config.batch_size:
                    if not config.dry_run:
                        conn.execute(update_stmt, pending)
                    pending.clear()
            if pending:
                if not config.dry_run:
                    conn.execute(update_stmt, pending)
                pending.clear()
            if config.progress:
                config.progress(f"scanned {stats.scanned}, changed {stats.changed}, skipped {stats.skipped}, failed {stats.failed}")

    stats.elapsed_seconds = round(time.perf_counter() - started, 3)
    stats.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return stats


def rollback_from_backup(
    *,
    url: str,
    table_name: str,
    id_column: str,
    hash_column: str,
    backup_path: str | Path,
    batch_size: int = 500,
) -> int:
    for name in (table_name, id_column, hash_column):
        if not IDENTIFIER_RE.match(name):
            raise MigrationError(f"unsafe SQL identifier: {name!r}")
    from sqlalchemy import MetaData, Table, bindparam, update

    engine = _connect(url)
    metadata = MetaData()
    table = Table(table_name, metadata, autoload_with=engine)
    stmt = update(table).where(table.c[id_column] == bindparam("b_id")).values({hash_column: bindparam("b_hash")})
    restored = 0
    buffer: list[dict[str, Any]] = []
    with engine.begin() as conn:
        with Path(backup_path).open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                if id_column not in row or hash_column not in row:
                    raise MigrationError("backup row is missing required columns")
                buffer.append({"b_id": row[id_column], "b_hash": row[hash_column]})
                if len(buffer) >= batch_size:
                    conn.execute(stmt, buffer)
                    restored += len(buffer)
                    buffer.clear()
            if buffer:
                conn.execute(stmt, buffer)
                restored += len(buffer)
    return restored


def dual_read(password: str, encoded: str, **kwargs: Any) -> bool:
    """A cutover verifier for old and new columns during rollout."""
    return verify_password(password, encoded, **kwargs).ok

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from kadavuchol.hashing import hash_password
from kadavuchol.migration import (
    DbMigrationConfig,
    MigrationError,
    rollback_from_backup,
    run_database_migration,
    verify_and_upgrade,
)
from kadavuchol.verify import verify_password


def _legacy(password: str) -> str:
    return hash_password(password, "md5", allow_unsafe=True)


def _database(path: Path, rows: list[tuple[str, str, str]]) -> str:
    with sqlite3.connect(path) as connection:
        connection.execute(
            "create table users (id integer primary key, password text, password_hash text, password_hash_v2 text)"
        )
        connection.executemany(
            "insert into users(password, password_hash, password_hash_v2) values (?, ?, ?)",
            rows,
        )
    return f"sqlite:///{path.as_posix()}"


def test_lazy_upgrade_only_after_successful_verification() -> None:
    old = _legacy("correct horse battery staple")
    good = verify_and_upgrade("correct horse battery staple", old)
    assert good.verified is True
    assert good.upgraded is True
    assert verify_password("correct horse battery staple", good.encoded).ok
    assert not verify_password("wrong", good.encoded).ok

    bad = verify_and_upgrade("wrong", old)
    assert bad.verified is False
    assert bad.upgraded is False
    assert bad.encoded == old


def test_database_stage_migration_and_rollback(tmp_path: Path) -> None:
    db = tmp_path / "stage.db"
    url = _database(db, [("one passphrase", _legacy("one passphrase"), "prior"), ("two passphrase", _legacy("two passphrase"), "prior")])
    backup = tmp_path / "backup.jsonl"
    config = DbMigrationConfig(
        url=url,
        table="users",
        id_column="id",
        hash_column="password_hash",
        target_column="password_hash_v2",
        password_column="password",
        allow_password_column=True,
        mode="rehash",
        backup_path=str(backup),
    )
    stats = run_database_migration(config)
    assert stats.scanned == 2
    assert stats.changed == 2
    assert stats.failed == 0
    assert json.loads(backup.read_text(encoding="utf-8").splitlines()[0])["password_hash_v2"] == "prior"

    with sqlite3.connect(db) as connection:
        rows = connection.execute("select password, password_hash, password_hash_v2 from users order by id").fetchall()
    for password, old, new in rows:
        assert old == _legacy(password)
        assert new.startswith("$argon2id$")
        assert verify_password(password, new).ok

    restored = rollback_from_backup(
        url=url,
        table_name="users",
        id_column="id",
        hash_column="password_hash_v2",
        backup_path=backup,
        batch_size=1,
    )
    assert restored == 2
    with sqlite3.connect(db) as connection:
        targets = [row[0] for row in connection.execute("select password_hash_v2 from users order by id")]
    assert targets == ["prior", "prior"]


def test_database_copy_mode_needs_no_password(tmp_path: Path) -> None:
    db = tmp_path / "copy.db"
    old = _legacy("copy me")
    url = _database(db, [("copy me", old, None)])
    stats = run_database_migration(
        DbMigrationConfig(
            url=url,
            table="users",
            id_column="id",
            hash_column="password_hash",
            target_column="password_hash_v2",
            mode="copy",
            backup_path=str(tmp_path / "copy-backup.jsonl"),
        )
    )
    assert stats.changed == 1
    with sqlite3.connect(db) as connection:
        target = connection.execute("select password_hash_v2 from users").fetchone()[0]
    assert target == old


def test_database_wrong_password_is_left_alone(tmp_path: Path) -> None:
    db = tmp_path / "bad.db"
    url = _database(db, [("a different password", _legacy("the real password"), "prior")])
    stats = run_database_migration(
        DbMigrationConfig(
            url=url,
            table="users",
            id_column="id",
            hash_column="password_hash",
            target_column="password_hash_v2",
            password_column="password",
            allow_password_column=True,
            mode="rehash",
            backup_path=str(tmp_path / "bad-backup.jsonl"),
        )
    )
    assert stats.failed == 1
    assert stats.changed == 0
    with sqlite3.connect(db) as connection:
        target = connection.execute("select password_hash_v2 from users").fetchone()[0]
    assert target == "prior"


def test_password_column_requires_explicit_permission(tmp_path: Path) -> None:
    db = tmp_path / "guard.db"
    url = _database(db, [("x", _legacy("x"), None)])
    config = DbMigrationConfig(
        url=url,
        table="users",
        id_column="id",
        hash_column="password_hash",
        target_column="password_hash_v2",
        password_column="password",
        mode="rehash",
    )
    with pytest.raises(MigrationError, match="allow-password-column"):
        run_database_migration(config)


def test_unsafe_identifier_is_rejected(tmp_path: Path) -> None:
    config = DbMigrationConfig(
        url=f"sqlite:///{(tmp_path / 'x.db').as_posix()}",
        table="users; drop table users",
        id_column="id",
        hash_column="hash",
        target_column="hash",
        mode="copy",
    )
    with pytest.raises(MigrationError, match="identifier"):
        run_database_migration(config)


def test_migrate_cli_dry_run(tmp_path, capsys) -> None:
    from kadavuchol.cli import main

    db = tmp_path / "cli.db"
    url = _database(db, [("cli passphrase", _legacy("cli passphrase"), None)])
    code = main(
        [
            "migrate",
            "--url",
            url,
            "--table",
            "users",
            "--hash-column",
            "password_hash",
            "--target-column",
            "password_hash_v2",
            "--mode",
            "copy",
            "--dry-run",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["dry_run"] is True
    assert payload["changed"] == 1

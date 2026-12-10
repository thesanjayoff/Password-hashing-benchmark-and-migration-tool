from __future__ import annotations

import csv
import json
from pathlib import Path

from kadavuchol.audit import AuditOptions, audit_file, audit_values, format_audit


ROWS = [
    ("$2b$12$lLr2/uFC1YcVQnCTsiRXSeVIEGJ58OLewN59rEU4YdJEI5Xqh0A0.", "1"),
    ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA", "2"),
    ("unsalted_sha1$" + "a" * 40, "3"),
    ("this looks like a plaintext password", "4"),
    ("pbkdf2_sha256$600000$c29tZXNhbHQ$" + "A" * 44, "5"),
]


def test_audit_csv_is_aggregate_only_and_masks_samples(tmp_path: Path) -> None:
    path = tmp_path / "users.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "password_hash"])
        writer.writerows((identifier, value) for value, identifier in ROWS)
    report = audit_file(path, AuditOptions(restricted=True))
    assert report.rows_scanned == len(ROWS)
    assert report.by_scheme["bcrypt"] >= 1
    assert report.by_scheme["plaintext_suspected"] == 1
    assert report.rehash_required >= 2
    assert report.samples == {}
    payload = json.dumps(report.to_dict())
    assert ROWS[0][0] not in payload


def test_show_samples_returns_only_masked_values(tmp_path: Path) -> None:
    report = audit_values((row[0] for row in ROWS), options=AuditOptions(restricted=False))
    assert report.samples
    for values in report.samples.values():
        for value in values:
            assert len(value) < 50


def test_jsonl_auto_detection(tmp_path: Path) -> None:
    path = tmp_path / "users.jsonl"
    path.write_text(
        "\n".join(json.dumps({"id": index, "hash": value}) for index, (value, _ident) in enumerate(ROWS)),
        encoding="utf-8",
    )
    report = audit_file(path)
    assert report.rows_scanned == len(ROWS)
    assert "bcrypt" in report.by_scheme


def test_duplicate_hashes_are_counted_without_retaining_them() -> None:
    report = audit_values(("unsalted_sha1$" + "a" * 40,) * 3)
    assert report.duplicate_hashes == 2


def test_report_text_never_contains_a_full_hash() -> None:
    report = audit_values((ROWS[0][0],), options=AuditOptions(restricted=False))
    text = format_audit(report)
    assert ROWS[0][0] not in text


def test_missing_column_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "users.csv"
    path.write_text("id,other\n1,2\n", encoding="utf-8")
    try:
        audit_file(path, AuditOptions(column="missing"))
    except ValueError as exc:
        assert "missing" in str(exc)
    else:
        raise AssertionError("expected a ValueError")

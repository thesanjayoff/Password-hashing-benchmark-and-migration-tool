from __future__ import annotations

import pytest

from kadavuchol.formats import detect, format_group


@pytest.mark.parametrize(
    ("encoded", "scheme", "group"),
    [
        ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA", "argon2id", "argon2"),
        ("$2b$12$U3glrwexM.ao2lI3ckugm.f.rn.AJcAOJ8fDm0yo1llV6i9WBWXc.", "bcrypt", "bcrypt"),
        ("$S$Dxl65W9p07LfQU7jvy5CnsyDpMoLujiAgzy123khcg1OJi/P9pKS", "drupal7", "drupal7"),
        ("pbkdf2_sha256$1500000$VBXs7Jba7vDYLGqOnRLYOH$dwtBSPBGS+lU81vBCrmlrbb8/DcQp1vgHybgPwz06X8=", "django_pbkdf2_sha256", "django"),
        ("scrypt$16384$KghrMZh09cek6Rr2nbVUT2$8$5$eH96zng8c4A5Vuc2fjOmo7c725UhVQ9FQfc+iuUBWdhOWbcJA5xEFSlF0ZGNufezEf3VzJ4QDuyJzNgRs6/daQ==", "django_scrypt", "django"),
        ("$P$HabcdefghpPeotcQosXwRRDyY5oPB0.", "phpass", "phpass"),
        ("$1$salt$qJH7.N4xYta3aEG/dfqo/0", "md5crypt", "md5crypt"),
        ("$6$salt1234$Zr07alHmuONZlfKILiGKKULQZaBG6Qmf5smHCNH35KnciTapZ7dItwaCv5SKZ1xH9ydG59SCgkdtsTqVWGhk81", "sha512crypt", "shacrypt"),
        ("scrypt:16384:8:1$c29tZXNhbHQ$00", "werkzeug_scrypt", "werkzeug"),
        ("{bcrypt}$2b$12$U3glrwexM.ao2lI3ckugm.f.rn.AJcAOJ8fDm0yo1llV6i9WBWXc.", "spring_bcrypt", "spring"),
        ("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19", "mysql_new", "mysql"),
        ("5d2e19393cc5ef67", "mysql_old", "mysql"),
    ],
)
def test_detect_supported_formats(encoded: str, scheme: str, group: str) -> None:
    info = detect(encoded)
    assert info.scheme == scheme
    assert info.malformed is False
    assert format_group(info) == group


def test_truncated_drupal_hash_is_parsed_and_flagged() -> None:
    info = detect("$S$Dxl65W9p07LfQU7jvy5CnsyDpMoLujiAgzy123khcg1OJi/P9pKS")
    assert info.scheme == "drupal7"
    assert info.truncated is True
    assert info.meta["stored_chars"] == 43


def test_malformed_django_prefix_is_reported() -> None:
    info = detect("pbkdf2_sha256$notenough")
    assert info.malformed is True
    assert info.scheme == "django_malformed"


def test_plaintext_heuristic_is_flagged() -> None:
    info = detect("correct horse battery staple", allow_plaintext=True)
    assert info.scheme == "plaintext_suspected"
    assert "plaintext" in " ".join(info.notes).lower()


def test_masking_never_returns_full_hash() -> None:
    info = detect("$2b$12$U3glrwexM.ao2lI3ckugm.f.rn.AJcAOJ8fDm0yo1llV6i9WBWXc.")
    masked = info.masked()
    public = info.to_public_dict()
    assert info.raw not in masked
    assert "raw" not in public
    assert public["masked"] == masked


def test_empty_is_handled() -> None:
    assert detect("").scheme == "empty"
    assert detect(None).scheme == "missing"

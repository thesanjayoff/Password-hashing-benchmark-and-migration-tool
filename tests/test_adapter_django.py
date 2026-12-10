from __future__ import annotations

from django.conf import settings

if not settings.configured:
    settings.configure(
        SECRET_KEY="test-only-key",
        PASSWORD_HASHERS=[
            "adapters.django_kadavuchol.KadavucholArgon2idHasher",
            "django.contrib.auth.hashers.PBKDF2PasswordHasher",
            "django.contrib.auth.hashers.Argon2PasswordHasher",
            "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
        ],
        USE_TZ=True,
        INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes"],
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
    )

import django

django.setup()

from django.contrib.auth.hashers import (  # noqa: E402
    PBKDF2PasswordHasher,
    check_password,
    identify_hasher,
    make_password,
)

from adapters.django_kadavuchol import PREFIX, upgrade_user_hash  # noqa: E402
from kadavuchol.verify import verify_password  # noqa: E402


class FakeUser:
    def __init__(self, password: str) -> None:
        self.password = password
        self.saved_with: list[str] | None = None

    def save(self, update_fields=None) -> None:
        self.saved_with = list(update_fields or [])


def test_kadavuchol_is_default_and_verifies() -> None:
    encoded = make_password("a long passphrase")
    assert encoded.startswith(PREFIX)
    assert identify_hasher(encoded).algorithm == "kadavuchol_argon2id"
    assert check_password("a long passphrase", encoded) is True
    assert check_password("wrong", encoded) is False
    assert verify_password("a long passphrase", encoded[len(PREFIX):]).ok is True


def test_legacy_pbkdf2_still_verifies() -> None:
    legacy = PBKDF2PasswordHasher().encode("legacy passphrase", "salt")
    assert check_password("legacy passphrase", legacy) is True
    assert upgrade_user_hash(FakeUser(legacy), "legacy passphrase")
    assert check_password("wrong", legacy) is False


def test_upgrade_rewrites_only_after_success() -> None:
    legacy = PBKDF2PasswordHasher().encode("legacy passphrase", "salt")
    user = FakeUser(legacy)
    assert upgrade_user_hash(user, "wrong") is False
    assert user.password == legacy
    assert user.saved_with is None

    assert upgrade_user_hash(user, "legacy passphrase") is True
    assert user.password.startswith(PREFIX)
    assert user.saved_with == ["password"]
    assert check_password("legacy passphrase", user.password) is True


def test_safe_summary_masks_values() -> None:
    encoded = make_password("a long passphrase")
    summary = identify_hasher(encoded).safe_summary(encoded)
    assert summary["algorithm"] == "kadavuchol_argon2id"
    assert encoded not in str(summary)
    assert "m=" in summary["parameters"]

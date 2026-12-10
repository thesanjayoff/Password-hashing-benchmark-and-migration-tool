"""Django integration for Kadavuchol.

Add the hasher first in PASSWORD_HASHERS, and optionally use the authentication
backend to upgrade a legacy hash after a successful login::

    PASSWORD_HASHERS = [
        "adapters.django_kadavuchol.KadavucholArgon2idHasher",
        "django.contrib.auth.hashers.PBKDF2PasswordHasher",
        "django.contrib.auth.hashers.Argon2PasswordHasher",
        "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
    ]
    AUTHENTICATION_BACKENDS = ["adapters.django_kadavuchol.KadavucholBackend"]

Django dispatches on the ``algorithm$`` prefix. Kadavuchol therefore stores a
prefix in front of the standard encoded Argon2id value; stripping the prefix
leaves a hash that this toolkit, passlib, and argon2-cffi can verify.
"""

from __future__ import annotations

import logging
from typing import Any

from django.contrib.auth.backends import ModelBackend
from django.contrib.auth.hashers import BasePasswordHasher, mask_hash

from kadavuchol.formats import detect
from kadavuchol.hashing import HashError, hash_password
from kadavuchol.migration import verify_and_upgrade
from kadavuchol.verify import needs_rehash, verify_password

logger = logging.getLogger(__name__)

PREFIX = "kadavuchol_argon2id$"


def strip_prefix(encoded: str) -> str:
    return encoded[len(PREFIX):] if encoded.startswith(PREFIX) else encoded


class KadavucholArgon2idHasher(BasePasswordHasher):
    algorithm = "kadavuchol_argon2id"
    library = ("kadavuchol", "kadavuchol")
    salt_entropy = 128

    def encode(self, password, salt, **kwargs: Any) -> str:
        self._check_encode_args(password, salt)
        return PREFIX + hash_password(password, "argon2id")

    def decode(self, encoded: str) -> dict[str, Any]:
        if not encoded.startswith(PREFIX):
            raise ValueError("not a Kadavuchol hash")
        info = detect(strip_prefix(encoded))
        return {
            "algorithm": self.algorithm,
            "hash": info.digest or "",
            "salt": info.salt or "",
            **{key: value for key, value in (info.params or {}).items()},
        }

    def verify(self, password: str, encoded: str) -> bool:
        if not encoded.startswith(PREFIX):
            return False
        try:
            return verify_password(password, strip_prefix(encoded)).ok
        except (ValueError, TypeError):
            return False

    def safe_summary(self, encoded: str) -> dict[str, Any]:
        info = detect(strip_prefix(encoded))
        params = ", ".join(f"{key}={value}" for key, value in sorted((info.params or {}).items()))
        return {
            "algorithm": self.algorithm,
            "parameters": params or "default",
            "salt": mask_hash(info.salt or ""),
            "hash": mask_hash(info.digest or ""),
        }

    def must_update(self, encoded: str) -> bool:
        if not encoded.startswith(PREFIX):
            return True
        try:
            return needs_rehash(strip_prefix(encoded))
        except (ValueError, TypeError):
            return True

    def harden_runtime(self, password: str, encoded: str) -> None:
        return None


def upgrade_user_hash(user: Any, password: str) -> bool:
    """Replace a verified legacy hash on an already-authenticated user.

    Returns True only when the stored value changed. The caller must have
    verified the password first; this function verifies again before writing.
    """

    stored = getattr(user, "password", None)
    if not stored:
        return False
    try:
        result = verify_and_upgrade(password, stored, upgrade_any=not stored.startswith(PREFIX))
    except (HashError, ValueError, TypeError):
        return False
    if not result.upgraded or result.encoded == stored:
        return False
    replacement = result.encoded
    if replacement.startswith("$") and not replacement.startswith(PREFIX):
        replacement = PREFIX + replacement
    user.password = replacement
    try:
        user.save(update_fields=["password"])
    except TypeError:
        user.save()
    return True


class KadavucholBackend(ModelBackend):
    """ModelBackend that upgrades a hash after a successful password check."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        user = super().authenticate(request, username=username, password=password, **kwargs)
        if user is None or not password:
            return None
        try:
            upgrade_user_hash(user, password)
        except Exception:
            logger.warning("hash upgrade failed; login continues with the existing hash")
        return user

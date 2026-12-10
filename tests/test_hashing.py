from __future__ import annotations

import pytest

from kadavuchol.formats import detect
from kadavuchol.hashing import HashError, hash_password, needs_rehash, validate_params
from kadavuchol.policy import load_policy
from kadavuchol.verify import verify_password


@pytest.mark.parametrize(
    "algorithm",
    ["argon2id", "scrypt", "bcrypt", "bcrypt_sha256", "pbkdf2_sha256", "pbkdf2_sha512"],
)
def test_roundtrip_modern_algorithms(algorithm: str) -> None:
    encoded = hash_password("correct horse battery staple", algorithm)
    assert verify_password("correct horse battery staple", encoded).ok is True
    assert verify_password("wrong", encoded).ok is False
    assert needs_rehash(encoded, load_policy()) is False


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256", "sha512"])
def test_fast_algorithms_require_explicit_opt_in(algorithm: str) -> None:
    with pytest.raises(HashError):
        hash_password("password", algorithm)
    encoded = hash_password("password", algorithm, allow_unsafe=True)
    assert verify_password("password", encoded).ok is True
    assert needs_rehash(encoded, load_policy()) is True


def test_bcrypt_rejects_long_passwords_but_wrapper_accepts_them() -> None:
    long_password = "a" * 80
    with pytest.raises(HashError):
        hash_password(long_password, "bcrypt")
    encoded = hash_password(long_password, "bcrypt_sha256")
    assert verify_password(long_password, encoded).ok is True


def test_weak_parameters_are_rejected() -> None:
    with pytest.raises(HashError):
        hash_password("password", "argon2id", {"m": 1024, "t": 1, "p": 1})
    with pytest.raises(HashError):
        hash_password("password", "bcrypt", {"cost": 2})
    with pytest.raises(HashError):
        hash_password("password", "pbkdf2_sha256", {"iterations": 10})


def test_validate_params_applies_defaults_and_rejects_unknown() -> None:
    params = validate_params("argon2id", None)
    assert params["m"] >= 19456
    with pytest.raises(HashError):
        validate_params("argon2id", {"unknown": 1})
    with pytest.raises(HashError):
        hash_password("password", "not-a-real-algorithm")


def test_new_password_normalization_is_stable() -> None:
    a = hash_password("pa\u00dfword", "argon2id")
    assert verify_password("pa\u00dfword", a).ok is True
    assert verify_password("password", a).ok is False
    assert detect(a).scheme == "argon2id"


def test_hash_for_benchmark_has_no_pepper() -> None:
    from kadavuchol.hashing import hash_for_benchmark

    encoded = hash_for_benchmark("benchmark", "bcrypt", {"cost": 10})
    assert detect(encoded).scheme == "bcrypt"
    assert verify_password("benchmark", encoded).ok is True

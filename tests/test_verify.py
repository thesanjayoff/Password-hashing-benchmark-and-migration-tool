from __future__ import annotations

import pytest

from kadavuchol.formats import detect
from kadavuchol.policy import load_policy
from kadavuchol.verify import VerifyResult, dummy_verify, needs_rehash_reasons, verify_password


CASES = [
    ("$2b$12$lLr2/uFC1YcVQnCTsiRXSeVIEGJ58OLewN59rEU4YdJEI5Xqh0A0.", "password"),
    ("bcrypt_sha256$$2b$12$U3glrwexM.ao2lI3ckugm.f.rn.AJcAOJ8fDm0yo1llV6i9WBWXc.", "password"),
    ("pbkdf2_sha256$1500000$VBXs7Jba7vDYLGqOnRLYOH$dwtBSPBGS+lU81vBCrmlrbb8/DcQp1vgHybgPwz06X8=", "password"),
    ("md5$somesalt$dfb4b540eb7192725c82593db80c2e40", "password"),
    ("sha1$somesalt$9ec0e4f056bb0402804443cc591e07acaf44b414", "password"),
    ("scrypt$16384$KghrMZh09cek6Rr2nbVUT2$8$5$eH96zng8c4A5Vuc2fjOmo7c725UhVQ9FQfc+iuUBWdhOWbcJA5xEFSlF0ZGNufezEf3VzJ4QDuyJzNgRs6/daQ==", "password"),
    ("$1$salt$qJH7.N4xYta3aEG/dfqo/0", "password"),
    ("$5$salt1234$gE8KpYvD9LAzPTx6KeNXM9OePUXoSspwHExbyJVN.0/", "password"),
    ("$6$salt1234$Zr07alHmuONZlfKILiGKKULQZaBG6Qmf5smHCNH35KnciTapZ7dItwaCv5SKZ1xH9ydG59SCgkdtsTqVWGhk81", "password"),
    ("$P$HabcdefghpPeotcQosXwRRDyY5oPB0.", "password"),
    ("5d2e19393cc5ef67", "password"),
    ("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19", "password"),
    ("$S$D1B8isyOkwTZR5J0K5xzFitOIj1Xu2vBKSphF3bsecXSmMn..Ytw", "superpassword"),
]


@pytest.mark.parametrize(("encoded", "password"), CASES)
def test_known_vectors_verify_and_reject_wrong_password(encoded: str, password: str) -> None:
    result = verify_password(password, encoded)
    assert isinstance(result, VerifyResult)
    assert result.ok is True
    assert verify_password(password + "x", encoded).ok is False


def test_drupal_rounds_are_capped_to_prevent_dos() -> None:
    encoded = "$S$zxl65W9p07LfQU7jvy5CnsyDpMoLujiAgzy123khcg1OJi/P9pKS"
    result = verify_password("anything", encoded)
    assert result.ok is False


def test_unsalted_fast_hashes_are_marked_for_rehash() -> None:
    policy = load_policy()
    reasons = needs_rehash_reasons("unsalted_sha1$" + "a" * 40, policy)
    assert reasons[0] is True
    assert any("legacy" in reason.lower() or "fast" in reason.lower() for reason in reasons[1])


def test_low_cost_scrypt_is_marked_for_rehash() -> None:
    policy = load_policy()
    encoded = "scrypt:16384:8:1$c29tZXNhbHQ$00"
    flagged, reasons = needs_rehash_reasons(encoded, policy)
    assert flagged is True
    assert any("scrypt" in reason.lower() for reason in reasons)


def test_unknown_hash_fails_closed() -> None:
    result = verify_password("password", "not-a-real-format")
    assert result.ok is False
    assert result.scheme == "unknown_text"


def test_dummy_verify_returns_none() -> None:
    assert dummy_verify("password") is None


def test_pepper_required_to_verify() -> None:
    from kadavuchol.hashing import hash_password
    from kadavuchol.peppers import MemoryPepperStore

    store = MemoryPepperStore({"p1": b"x" * 32}, "p1")
    encoded = hash_password("secret", "argon2id", pepper_store=store)
    assert verify_password("secret", encoded, pepper_store=store).ok is True
    assert verify_password("secret", encoded).ok is False
    assert detect(encoded).scheme == "kadavuchol_pepper"

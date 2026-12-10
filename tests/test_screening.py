from __future__ import annotations

import hashlib
import io
import json

from kadavuchol.cli import main
from kadavuchol.screening import check_pwned, screen_password


def _suffix(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest().upper()[5:]


def test_common_password_is_blocked_by_local_list() -> None:
    result = screen_password("password", blocklist={"password"}, min_length=1)
    assert result.allowed is False
    assert any("blocklist" in reason for reason in result.reasons)


def test_long_unique_passphrase_is_allowed() -> None:
    result = screen_password("correct horse battery staple 7", blocklist=set())
    assert result.allowed is True
    assert result.reasons == []
    assert result.normalized_length == 30


def test_short_password_is_blocked_without_composition_rules() -> None:
    result = screen_password("Ab1!", blocklist=set())
    assert result.allowed is False
    assert any("15-character minimum" in reason for reason in result.reasons)
    result = screen_password("Ab1!cd8x", blocklist=set(), mfa=True)
    assert result.allowed is True


def test_account_context_is_blocked() -> None:
    result = screen_password("sanjay-is-not-a-password", context=["sanjay@example.com"], blocklist=set())
    assert result.allowed is False
    assert any("context" in reason for reason in result.reasons)


def test_breach_check_uses_only_a_five_character_prefix() -> None:
    seen: list[str] = []

    def fake_client(prefix: str) -> str:
        seen.append(prefix)
        return f"0000000000000000000000000000000000A:3\n{_suffix('breached passphrase')}:42\n"

    result = screen_password(
        "breached passphrase",
        blocklist=set(),
        check_breach=True,
        hibp_client=fake_client,
    )
    assert seen and len(seen[0]) == 5 and seen[0].isupper()
    assert result.allowed is False
    assert result.breach_count == 42
    assert result.breach_checked is True
    assert any("42" in reason for reason in result.reasons)


def test_breach_failure_is_reported_without_claiming_safety() -> None:
    def broken(_: str) -> str:
        raise TimeoutError("test timeout")

    count, error = check_pwned("a passphrase", client=broken)
    assert count == 0
    assert error and "TimeoutError" in error

    result = screen_password(
        "a long unique passphrase",
        blocklist=set(),
        check_breach=True,
        hibp_client=broken,
    )
    assert result.allowed is True
    assert result.breach_checked is False
    assert result.warnings


def test_cli_screen_reads_stdin_and_returns_status(monkeypatch) -> None:
    out = io.StringIO()
    secret = "unique-cli-secret-123"
    monkeypatch.setattr("sys.stdin", io.StringIO(secret + "\n"))
    monkeypatch.setattr("sys.stdout", out)
    assert main(["screen", "--password-stdin", "--min-length", "30"]) == 1
    payload = json.loads(out.getvalue())
    assert payload["allowed"] is False
    assert secret not in json.dumps(payload)

    out = io.StringIO()
    monkeypatch.setattr("sys.stdin", io.StringIO("a sufficiently long and unique phrase\n"))
    monkeypatch.setattr("sys.stdout", out)
    assert main(["screen", "--password-stdin"]) == 0
    assert json.loads(out.getvalue())["allowed"] is True

"""Password screening without composition rules or password recovery.

The local check is exact-match blocklist screening plus context terms. Optional
breach checking uses the Pwned Passwords range API and sends only the first five
characters of a SHA-1 digest; the full password and full digest never leave the
machine. HIBP is off unless the caller explicitly enables it.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .config import BLOCKLIST_PATH
from .policy import Policy, load_policy

PWNED_RANGE_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "Kadavuchol-password-screen/0.1"
TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


@dataclass
class ScreeningResult:
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    breach_count: int | None = None
    breach_checked: bool = False
    normalized_length: int = 0

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _normalize(password: str) -> str:
    return unicodedata.normalize("NFKC", password)


def load_blocklist(path: str | Path | None = None) -> set[str]:
    path = Path(path) if path else BLOCKLIST_PATH
    entries: set[str] = set()
    if not path.exists():
        return entries
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            entry = line.strip()
            if entry and not entry.startswith("#"):
                entries.add(_normalize(entry).casefold())
    return entries


def _context_tokens(context: Iterable[str] | None) -> set[str]:
    tokens: set[str] = set()
    for value in context or ():
        for token in TOKEN_RE.findall(_normalize(str(value)).casefold()):
            if len(token) >= 3:
                tokens.add(token)
    return tokens


def _pwned_digest(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def check_pwned(
    password: str,
    *,
    client: Callable[[str], str] | None = None,
    timeout: float = 3.0,
) -> tuple[int, str | None]:
    """Return (count, error). Only the five-character prefix is transmitted."""

    prefix, suffix = _pwned_digest(password)
    try:
        if client is not None:
            body = client(prefix)
        else:
            import httpx

            response = httpx.get(
                f"{PWNED_RANGE_URL}{prefix}",
                headers={"Add-Padding": "true", "User-Agent": USER_AGENT},
                timeout=timeout,
                follow_redirects=False,
            )
            response.raise_for_status()
            body = response.text
    except Exception as exc:
        return 0, f"breach check unavailable ({type(exc).__name__}); the local check still applies"
    for line in body.splitlines():
        candidate, _, raw_count = line.partition(":")
        if hmac.compare_digest(candidate.strip().upper(), suffix):
            try:
                return int(raw_count.strip()), None
            except ValueError:
                return 0, "breach check returned an unreadable count"
    return 0, None


def screen_password(
    password: str,
    *,
    context: Iterable[str] | None = None,
    policy: Policy | None = None,
    blocklist: set[str] | None = None,
    mfa: bool = False,
    min_length: int | None = None,
    check_breach: bool = False,
    hibp_client: Callable[[str], str] | None = None,
) -> ScreeningResult:
    policy = policy or load_policy()
    password_policy = policy.password_policy
    normalized = _normalize(password)
    reasons: list[str] = []
    warnings: list[str] = []

    if not normalized:
        reasons.append("password is empty")
    if "\x00" in normalized:
        reasons.append("password contains a NUL character")

    max_length = int(password_policy.get("max_length_supported", 1024))
    if len(normalized) > max_length:
        reasons.append(f"password is longer than the supported {max_length} characters")
    minimum = min_length
    if minimum is None:
        minimum = int(password_policy.get("min_length_with_mfa" if mfa else "min_length_single_factor", 15))
    if 0 < len(normalized) < minimum:
        reasons.append(f"password is shorter than the {minimum}-character minimum")

    entries = load_blocklist() if blocklist is None else blocklist
    if normalized.casefold() in entries:
        reasons.append("password appears on the local common-password blocklist")

    tokens = _context_tokens(context)
    folded = normalized.casefold()
    for token in sorted(tokens):
        if len(token) >= 3 and token in folded:
            reasons.append("password contains a username or account context term")

    result = ScreeningResult(
        allowed=not reasons,
        reasons=reasons,
        warnings=warnings,
        normalized_length=len(normalized),
    )
    if check_breach and normalized:
        count, error = check_pwned(normalized, client=hibp_client)
        result.breach_checked = error is None
        result.breach_count = count if error is None else None
        if error:
            result.warnings.append(error)
        elif count:
            result.reasons.append(f"password appears in {count:,} known breach records")
            result.allowed = False
    return result

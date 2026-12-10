"""Flask login helper for Kadavuchol.

Flask does not prescribe a user model or password column, so the adapter uses
two callbacks: one to read the stored hash and one to persist a replacement.
The password is only upgraded after a successful verification, and the new hash
is self-checked before the callback runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from kadavuchol.hashing import HashError, hash_password
from kadavuchol.migration import verify_and_upgrade


@dataclass
class LoginResult:
    verified: bool
    upgraded: bool


class KadavucholLoginManager:
    def __init__(
        self,
        *,
        get_hash: Callable[[Any], str | None],
        set_hash: Callable[[Any, str], None],
        target_algorithm: str = "argon2id",
        target_params: dict[str, Any] | None = None,
        pepper_store: Any = None,
        commit: Callable[[], None] | None = None,
        upgrade_any: bool = True,
    ) -> None:
        self.get_hash = get_hash
        self.set_hash = set_hash
        self.target_algorithm = target_algorithm
        self.target_params = target_params
        self.pepper_store = pepper_store
        self.commit = commit
        self.upgrade_any = upgrade_any

    def hash(self, password: str) -> str:
        return hash_password(
            password,
            self.target_algorithm,
            self.target_params,
            pepper_store=self.pepper_store,
        )

    def login(self, user: Any, password: str) -> LoginResult:
        stored = self.get_hash(user)
        if not stored:
            return LoginResult(False, False)
        try:
            result = verify_and_upgrade(
                password,
                stored,
                target_algorithm=self.target_algorithm,
                target_params=self.target_params,
                pepper_store=self.pepper_store,
                upgrade_any=self.upgrade_any,
            )
        except (HashError, ValueError, TypeError):
            return LoginResult(False, False)
        if not result.verified:
            return LoginResult(False, False)
        if result.upgraded and result.encoded != stored:
            self.set_hash(user, result.encoded)
            if self.commit:
                self.commit()
            return LoginResult(True, True)
        return LoginResult(True, False)


def init_app(app: Any, manager: KadavucholLoginManager) -> None:
    """Expose the manager on ``app.extensions`` without touching Flask internals."""

    app.extensions["kadavuchol"] = manager

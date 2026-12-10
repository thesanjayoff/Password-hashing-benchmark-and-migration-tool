"""Versioned peppers loaded from environment, file, or a vault adapter.

Peppers are defense in depth. They are never written to the password database,
never included in reports, and never logged.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .config import env_key

PEPPER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class PepperError(ValueError):
    pass


def _decode_key(value: str) -> bytes:
    text = value.strip()
    if text.startswith("base64:"):
        return base64.b64decode(text[7:], validate=True)
    if text.startswith("hex:"):
        return bytes.fromhex(text[4:])
    try:
        decoded = base64.b64decode(text, validate=True)
        if len(decoded) >= 16:
            return decoded
    except Exception:
        pass
    return text.encode("utf-8")


class PepperStore(Protocol):
    current_id: str

    def get(self, pepper_id: str) -> bytes | None: ...

    def get_current_key(self) -> bytes: ...

    def describe(self) -> str: ...


@dataclass
class MemoryPepperStore:
    peppers: dict[str, bytes]
    current_id: str

    def get(self, pepper_id: str) -> bytes | None:
        return self.peppers.get(pepper_id)

    def get_current_key(self) -> bytes:
        key = self.peppers.get(self.current_id)
        if key is None:
            raise PepperError(f"current pepper {self.current_id!r} is not present")
        return key

    def describe(self) -> str:
        return f"memory store with pepper ids {sorted(self.peppers)}"

    def __repr__(self) -> str:
        return f"MemoryPepperStore(ids={sorted(self.peppers)}, current={self.current_id!r})"


class EnvPepperStore:
    def __init__(self, prefix: str | None = None, current_id: str | None = None) -> None:
        self.prefix = prefix or env_key("PEPPER")
        self.current_id = current_id or os.environ.get(f"{self.prefix}_CURRENT") or "p1"
        if not PEPPER_ID_RE.match(self.current_id):
            raise PepperError("current pepper id has an invalid form")
        self._keys: dict[str, bytes] = {}
        direct = os.environ.get(self.prefix)
        if direct:
            self._keys[self.current_id] = _decode_key(direct)
        for name, value in os.environ.items():
            marker = f"{self.prefix}_"
            if name.startswith(marker) and name not in {f"{self.prefix}_CURRENT"}:
                pepper_id = name[len(marker):].lower()
                if PEPPER_ID_RE.match(pepper_id):
                    self._keys[pepper_id] = _decode_key(value)
        if not self._keys:
            raise PepperError(f"no pepper values found in environment prefix {self.prefix}")

    def get(self, pepper_id: str) -> bytes | None:
        return self._keys.get(pepper_id)

    def get_current_key(self) -> bytes:
        key = self._keys.get(self.current_id)
        if key is None:
            raise PepperError(f"current pepper {self.current_id!r} is not present")
        return key

    def describe(self) -> str:
        return f"environment store (prefix {self.prefix}, ids {sorted(self._keys)}, current {self.current_id})"


class FilePepperStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if not self.path.exists():
            raise PepperError(f"pepper file not found: {self.path}")
        try:
            mode = stat.S_IMODE(self.path.stat().st_mode)
            if os.name == "posix" and mode & 0o077:
                raise PepperError(f"pepper file permissions are too open ({oct(mode)}); restrict to the owning user")
        except OSError:
            pass
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise PepperError(f"pepper file is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise PepperError("pepper file must contain a JSON object")
        self.current_id = str(data.get("current_id", ""))
        if not PEPPER_ID_RE.match(self.current_id):
            raise PepperError("pepper file current_id is missing or invalid")
        raw = data.get("peppers")
        if not isinstance(raw, dict) or not raw:
            raise PepperError("pepper file must contain a non-empty peppers object")
        self._keys: dict[str, bytes] = {}
        for pepper_id, value in raw.items():
            if not PEPPER_ID_RE.match(str(pepper_id)):
                raise PepperError(f"invalid pepper id: {pepper_id!r}")
            if not isinstance(value, str):
                raise PepperError(f"pepper value for {pepper_id} must be a string")
            self._keys[str(pepper_id)] = _decode_key(value)
        self.get_current_key()

    def get(self, pepper_id: str) -> bytes | None:
        return self._keys.get(pepper_id)

    def get_current_key(self) -> bytes:
        key = self._keys.get(self.current_id)
        if key is None:
            raise PepperError(f"current pepper {self.current_id!r} is not present")
        return key

    def describe(self) -> str:
        return f"file store ({self.path.name}, ids {sorted(self._keys)}, current {self.current_id})"


class VaultClient(Protocol):
    def read(self, path: str) -> dict[str, Any]: ...


class VaultPepperStore:
    """Adapter for a vault client supplied by the operator.

    The toolkit never opens a network connection itself for this adapter; the
    caller provides an already-authenticated client object.
    """

    def __init__(self, client: VaultClient, path: str) -> None:
        self.client = client
        self.path = path
        self._keys: dict[str, bytes] = {}
        data = client.read(path)
        self.current_id = str(data.get("current_id", ""))
        if not PEPPER_ID_RE.match(self.current_id):
            raise PepperError("vault pepper current_id is missing or invalid")
        for pepper_id, value in dict(data.get("peppers", {})).items():
            if not PEPPER_ID_RE.match(str(pepper_id)):
                raise PepperError(f"invalid pepper id: {pepper_id!r}")
            self._keys[str(pepper_id)] = _decode_key(str(value))
        self.get_current_key()

    def get(self, pepper_id: str) -> bytes | None:
        return self._keys.get(pepper_id)

    def get_current_key(self) -> bytes:
        key = self._keys.get(self.current_id)
        if key is None:
            raise PepperError(f"current pepper {self.current_id!r} is not present")
        return key

    def describe(self) -> str:
        return f"vault adapter ({self.path}, ids {sorted(self._keys)}, current {self.current_id})"


def generate_pepper() -> str:
    return secrets.token_urlsafe(32)


def create_file_store(path: str | Path, pepper_id: str = "p1", key: str | None = None) -> Path:
    if not PEPPER_ID_RE.match(pepper_id):
        raise PepperError("invalid pepper id")
    path = Path(path)
    if path.exists():
        raise PepperError(f"refusing to overwrite existing pepper file: {path}")
    data = {"current_id": pepper_id, "peppers": {pepper_id: generate_pepper() if key is None else key}}
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def load_pepper_store(spec: str | None = None, vault_client: VaultClient | None = None) -> PepperStore | None:
    if not spec:
        prefix = env_key("PEPPER")
        if os.environ.get(prefix) or any(name.startswith(f"{prefix}_") for name in os.environ):
            try:
                return EnvPepperStore(prefix)
            except PepperError:
                return None
        return None
    if spec.startswith("env:"):
        return EnvPepperStore(spec[4:] or None)
    if spec.startswith("env"):
        return EnvPepperStore()
    if spec.startswith("file:"):
        return FilePepperStore(spec[5:])
    if spec.startswith("vault:"):
        if vault_client is None:
            raise PepperError("a vault client must be supplied for vault pepper stores")
        return VaultPepperStore(vault_client, spec[6:])
    return FilePepperStore(spec)


def rotate_file_store(path: str | Path, new_id: str, new_key: str | None = None) -> Path:
    if not PEPPER_ID_RE.match(new_id):
        raise PepperError("new pepper id has an invalid form")
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if new_id in data.get("peppers", {}):
        raise PepperError(f"pepper id already exists: {new_id}")
    data.setdefault("peppers", {})[new_id] = new_key or generate_pepper()
    data["previous_id"] = data.get("current_id")
    data["current_id"] = new_id
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path

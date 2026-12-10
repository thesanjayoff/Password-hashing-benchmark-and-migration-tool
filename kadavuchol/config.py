"""Single source of truth for the application name and runtime defaults.

Rename the product by changing APP_NAME / APP_SLUG here. No other module
hard-codes the display name.
"""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "Kadavuchol"
APP_SLUG = "kadavuchol"
VERSION = "0.1.0"

PACKAGE_DIR = Path(__file__).resolve().parent
DATA_DIR = PACKAGE_DIR / "data"
DEFAULT_POLICY_PATH = DATA_DIR / "policy.json"
ATTACKER_EXAMPLES_PATH = DATA_DIR / "attacker_examples.json"
BLOCKLIST_PATH = DATA_DIR / "blocklist.txt"

DEFAULT_LATENCY_P95_MS = 300.0
DEFAULT_MEMORY_BUDGET_MIB = 512.0
DEFAULT_CONCURRENCY = 10
DEFAULT_PEAK_LOGINS_PER_SECOND = 25.0
DEFAULT_MAX_PASSWORD_BYTES = 1024
DEFAULT_BCRYPT_MAX_BYTES = 72
DEFAULT_HASH_INPUT_LIMIT = 8192
DEFAULT_AUDIT_ROW_LIMIT = 5_000_000
DEFAULT_BATCH_SIZE = 500
DEFAULT_STALE_POLICY_DAYS = 180
DEFAULT_LOCAL_BIND = "127.0.0.1"
LOCALHOST_ONLY = True


def home() -> Path:
    raw = os.environ.get(f"{APP_SLUG.upper()}_HOME")
    path = Path(raw).expanduser() if raw else Path.home() / f".{APP_SLUG}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def profiles_dir() -> Path:
    path = home() / "profiles"
    path.mkdir(parents=True, exist_ok=True)
    return path


def reports_dir() -> Path:
    path = home() / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def state_dir() -> Path:
    path = home() / "state"
    path.mkdir(parents=True, exist_ok=True)
    return path


def env_key(name: str) -> str:
    return f"{APP_SLUG.upper()}_{name}"


DATA_HANDLING_STATEMENT = (
    "Hash values, passwords, peppers, and keys are sensitive. This tool keeps "
    "audited hash data in memory, never copies hash values into logs or reports, "
    "and displays only masked values. Reports contain aggregate counts and format "
    "names only. Nothing is sent off the machine unless the operator explicitly "
    "enables the breached-password range check, which sends only the first five "
    "hexadecimal characters of a SHA-1 hash to the Pwned Passwords API."
)

OUTBOUND_CONNECTIONS = (
    "Default: none. Optional: api.pwnedpasswords.com (range API, k-anonymity, "
    "off by default)."
)

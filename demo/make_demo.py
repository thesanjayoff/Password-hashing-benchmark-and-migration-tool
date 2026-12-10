"""Generate a synthetic hash dump for trying the audit command.

The passwords used here are throwaway demo values and are not written to disk.
The resulting hashes are not credentials for any real account.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from kadavuchol.hashing import hash_password  # noqa: E402
OUT = HERE / "sample_users.csv"

def django_pbkdf2(password: str) -> str:
    salt = secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 600_000)
    return f"pbkdf2_sha256$600000${salt}${base64.b64encode(digest).decode()}"


ROWS = [
    ("argon2id", {"m": 65536, "t": 3, "p": 4}, False),
    ("scrypt", {"N": 131072, "r": 8, "p": 1}, False),
    ("bcrypt", {"cost": 10}, False),
    ("pbkdf2_sha256", {"iterations": 600_000}, False),
    ("django_pbkdf2_sha256", {"iterations": 600_000}, False),
    ("bcrypt", {"cost": 5}, True),
    ("md5", {}, True),
    ("sha1", {}, True),
]


def main() -> int:
    records = []
    for index, (algorithm, params, unsafe) in enumerate(ROWS, start=1):
        password = f"demo-only-password-{index:02d}"
        encoded = (
            django_pbkdf2(password)
            if algorithm == "django_pbkdf2_sha256"
            else hash_password(password, algorithm, params, allow_unsafe=unsafe)
        )
        records.append({"id": index, "email": f"demo{index:02d}@example.invalid", "password_hash": encoded})
    records.append({"id": 9, "email": "empty09@example.invalid", "password_hash": ""})

    with OUT.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["id", "email", "password_hash"])
        writer.writeheader()
        writer.writerows(records)
    print(f"wrote {OUT} with {len(records)} synthetic rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

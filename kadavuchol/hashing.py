"""Current-format hashing wrappers built on maintained libraries."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import string
import unicodedata
from dataclasses import dataclass
from typing import Any

from .config import APP_SLUG, DEFAULT_BCRYPT_MAX_BYTES, DEFAULT_MAX_PASSWORD_BYTES
from .verify import VerifyResult, needs_rehash as _needs_rehash, needs_rehash_reasons, verify_password, verify_parsed

FAST_ALGORITHMS = {"md5", "sha1", "sha256", "sha512"}

ALGORITHM_SPECS: dict[str, dict[str, Any]] = {
    "argon2id": {
        "display": "Argon2id",
        "family": "argon2",
        "library": "argon2-cffi (libargon2)",
        "fips_140": False,
        "password_suitable": True,
        "params": ("m", "t", "p"),
        "default": {"m": 65536, "t": 3, "p": 4},
    },
    "scrypt": {
        "display": "scrypt",
        "family": "scrypt",
        "library": "Python hashlib.scrypt (OpenSSL)",
        "fips_140": False,
        "password_suitable": True,
        "params": ("N", "r", "p"),
        "default": {"N": 131072, "r": 8, "p": 1},
    },
    "bcrypt": {
        "display": "bcrypt",
        "family": "bcrypt",
        "library": "bcrypt (pyca)",
        "fips_140": False,
        "password_suitable": True,
        "params": ("cost",),
        "default": {"cost": 12},
    },
    "bcrypt_sha256": {
        "display": "bcrypt_sha256",
        "family": "bcrypt",
        "library": "bcrypt (pyca) with SHA-256 pre-hash",
        "fips_140": False,
        "password_suitable": True,
        "params": ("cost",),
        "default": {"cost": 12},
    },
    "pbkdf2_sha256": {
        "display": "PBKDF2-HMAC-SHA256",
        "family": "pbkdf2",
        "library": "Python hashlib (OpenSSL)",
        "fips_140": True,
        "password_suitable": True,
        "params": ("iterations",),
        "default": {"iterations": 600000},
    },
    "pbkdf2_sha512": {
        "display": "PBKDF2-HMAC-SHA512",
        "family": "pbkdf2",
        "library": "Python hashlib (OpenSSL)",
        "fips_140": True,
        "password_suitable": True,
        "params": ("iterations",),
        "default": {"iterations": 210000},
    },
    "md5": {"display": "MD5 (comparison only)", "family": "fast", "library": "hashlib", "fips_140": False, "password_suitable": False, "params": (), "default": {}},
    "sha1": {"display": "SHA-1 (comparison only)", "family": "fast", "library": "hashlib", "fips_140": False, "password_suitable": False, "params": (), "default": {}},
    "sha256": {"display": "SHA-256 (comparison only)", "family": "fast", "library": "hashlib", "fips_140": False, "password_suitable": False, "params": (), "default": {}},
    "sha512": {"display": "SHA-512 (comparison only)", "family": "fast", "library": "hashlib", "fips_140": False, "password_suitable": False, "params": (), "default": {}},
}

PASSWORD = "kadavuchol-synthetic-password-42!"


class HashError(ValueError):
    pass


@dataclass
class HashExample:
    algorithm: str
    params: dict[str, Any]
    encoded: str
    masked: str


def _normalize_new(password: str | bytes) -> bytes:
    if isinstance(password, bytes):
        value = password
    else:
        value = unicodedata.normalize("NFKC", password).encode("utf-8")
    if len(value) > DEFAULT_MAX_PASSWORD_BYTES:
        raise HashError(f"password exceeds the accepted maximum of {DEFAULT_MAX_PASSWORD_BYTES} bytes")
    return value


def validate_params(algorithm: str, params: dict[str, Any] | None, enforce_minimums: bool = False) -> dict[str, Any]:
    if algorithm not in ALGORITHM_SPECS:
        raise HashError(f"unknown algorithm: {algorithm}")
    params = dict(params or ALGORITHM_SPECS[algorithm]["default"])
    if algorithm == "argon2id":
        m, t, p = int(params.get("m", 0)), int(params.get("t", 0)), int(params.get("p", 0))
        if m < 8 or m > 4 * 1024 * 1024:
            raise HashError("Argon2id memory must be between 8 KiB and 4 GiB")
        if t < 1 or t > 64:
            raise HashError("Argon2id time cost must be between 1 and 64")
        if p < 1 or p > 64:
            raise HashError("Argon2id parallelism must be between 1 and 64")
        if enforce_minimums and (m < 19456 or t < 2):
            raise HashError("Argon2id parameters are below the current policy minimum (m=19456, t=2)")
        return {"m": m, "t": t, "p": p}
    if algorithm == "scrypt":
        n, r, p = int(params.get("N", 0)), int(params.get("r", 0)), int(params.get("p", 0))
        if n < 2 or n > (1 << 22) or n & (n - 1):
            raise HashError("scrypt N must be a power of two between 2 and 2^22")
        if r < 1 or r > 64:
            raise HashError("scrypt r must be between 1 and 64")
        if p < 1 or p > 64:
            raise HashError("scrypt p must be between 1 and 64")
        if enforce_minimums and (n < (1 << 17) or r < 8):
            raise HashError("scrypt parameters are below the current policy minimum (N=2^17, r=8)")
        return {"N": n, "r": r, "p": p}
    if algorithm in {"bcrypt", "bcrypt_sha256"}:
        cost = int(params.get("cost", 0))
        if cost < 4 or cost > 16:
            raise HashError("bcrypt cost must be between 4 and 16 for safe operation")
        if enforce_minimums and cost < 10:
            raise HashError("bcrypt cost is below the current policy minimum of 10")
        return {"cost": cost}
    if algorithm.startswith("pbkdf2_"):
        iterations = int(params.get("iterations", 0))
        if iterations < 1 or iterations > 50_000_000:
            raise HashError("PBKDF2 iterations must be between 1 and 50,000,000")
        floor = 600_000 if algorithm == "pbkdf2_sha256" else 210_000
        if enforce_minimums and iterations < floor:
            raise HashError(f"{algorithm} iterations are below the current policy minimum of {floor}")
        return {"iterations": iterations}
    return {}


def _salt_bytes(length: int = 16) -> bytes:
    return secrets.token_bytes(length)


def _salt_ascii(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _hash_bytes(raw: bytes, algorithm: str, params: dict[str, Any], enforce_minimums: bool = False) -> str:
    params = validate_params(algorithm, params, enforce_minimums=enforce_minimums)
    if algorithm == "argon2id":
        import argon2

        hasher = argon2.PasswordHasher(
            time_cost=params["t"],
            memory_cost=params["m"],
            parallelism=params["p"],
            hash_len=32,
            salt_len=16,
        )
        return hasher.hash(raw)
    if algorithm == "scrypt":
        salt = _salt_ascii(16).encode("ascii")
        digest = hashlib.scrypt(
            raw,
            salt=salt,
            n=params["N"],
            r=params["r"],
            p=params["p"],
            dklen=32,
            maxmem=max(64 * 1024 * 1024, 128 * params["N"] * params["r"] * 2),
        )
        return f"scrypt:{params['N']}:{params['r']}:{params['p']}${salt.decode()}${digest.hex()}"
    if algorithm in {"bcrypt", "bcrypt_sha256"}:
        import bcrypt

        if algorithm == "bcrypt":
            if len(raw) > DEFAULT_BCRYPT_MAX_BYTES:
                raise HashError("bcrypt truncates passwords at 72 bytes; use bcrypt_sha256 or Argon2id for long passwords")
            material = raw
        else:
            material = binascii.hexlify(hashlib.sha256(raw).digest())
        salt = bcrypt.gensalt(rounds=params["cost"], prefix=b"2b")
        encoded = bcrypt.hashpw(material, salt).decode("ascii")
        return f"bcrypt_sha256${encoded}" if algorithm == "bcrypt_sha256" else encoded
    if algorithm == "pbkdf2_sha256" or algorithm == "pbkdf2_sha512":
        variant = algorithm.split("_", 1)[1]
        salt = _salt_ascii(16)
        digest = hashlib.pbkdf2_hmac(variant, raw, salt.encode("ascii"), params["iterations"], dklen=32)
        return f"pbkdf2_{variant}${params['iterations']}${salt}${base64.b64encode(digest).decode('ascii')}"
    if algorithm in FAST_ALGORITHMS:
        return hashlib.new(algorithm, raw).hexdigest()
    raise HashError(f"unsupported algorithm: {algorithm}")


def hash_password(
    password: str | bytes,
    algorithm: str = "argon2id",
    params: dict[str, Any] | None = None,
    pepper_store: Any = None,
    allow_unsafe: bool = False,
) -> str:
    """Hash a password with the chosen algorithm.

    Fast hashes are refused for storage unless allow_unsafe is set, which is
    used only for benchmark fixtures and never by the migration API.
    """
    spec = ALGORITHM_SPECS.get(algorithm)
    if spec is None:
        raise HashError(f"unknown algorithm: {algorithm}")
    if not spec["password_suitable"] and not allow_unsafe:
        raise HashError(f"{algorithm} is not suitable for password storage; use it only for benchmark comparison")
    params = validate_params(algorithm, params)
    raw = _normalize_new(password)
    if algorithm in FAST_ALGORITHMS:
        return _hash_bytes(raw, algorithm, params, enforce_minimums=not allow_unsafe)
    if pepper_store is not None:
        key = pepper_store.get_current_key()
        pepper_id = pepper_store.current_id
        digest = hmac.new(key, raw, hashlib.sha256).digest()
        inner = _hash_bytes(digest, algorithm, params, enforce_minimums=not allow_unsafe)
        return f"{APP_SLUG}$v1${pepper_id}${inner}"
    return _hash_bytes(raw, algorithm, params, enforce_minimums=not allow_unsafe)


def hash_for_benchmark(password: str | bytes, algorithm: str, params: dict[str, Any]) -> str:
    if algorithm not in ALGORITHM_SPECS:
        raise HashError(f"unknown algorithm: {algorithm}")
    return hash_password(password, algorithm, params, allow_unsafe=True)


def verify(
    password: str | bytes,
    encoded: str,
    pepper_store: Any = None,
    allow_plaintext: bool = False,
) -> VerifyResult:
    return verify_password(password, encoded, pepper_store=pepper_store, allow_plaintext=allow_plaintext)


def needs_rehash(
    encoded: str,
    policy: Any,
    pepper_store: Any = None,
    require_pepper: bool = False,
) -> bool:
    return _needs_rehash(encoded, policy, pepper_store=pepper_store, require_pepper=require_pepper)


def rehash_reasons(encoded: str, policy: Any, pepper_store: Any = None, require_pepper: bool = False) -> list[str]:
    return needs_rehash_reasons(encoded, policy, pepper_store=pepper_store, require_pepper=require_pepper)[1]


def encoded_example(algorithm: str, params: dict[str, Any] | None = None) -> HashExample:
    encoded = hash_for_benchmark(PASSWORD, algorithm, validate_params(algorithm, params))
    from .formats import detect

    info = detect(encoded, allow_plaintext=False)
    return HashExample(algorithm=algorithm, params=validate_params(algorithm, params), encoded=encoded, masked=info.masked())


def library_snippets(algorithm: str, params: dict[str, Any] | None = None, language: str = "python") -> str:
    params = validate_params(algorithm, params)
    if language in {"python", "django", "flask"}:
        if algorithm == "argon2id":
            return (
                "from argon2 import PasswordHasher\n"
                f"hasher = PasswordHasher(time_cost={params['t']}, memory_cost={params['m']}, parallelism={params['p']})\n"
                "encoded = hasher.hash(password)\n"
            )
        if algorithm == "scrypt":
            return (
                "import hashlib, secrets\n"
                "salt = secrets.token_bytes(16)\n"
                f"digest = hashlib.scrypt(password, salt=salt, n={params['N']}, r={params['r']}, p={params['p']}, dklen=32)\n"
            )
        if algorithm.startswith("bcrypt"):
            pre = "binascii.hexlify(hashlib.sha256(password).digest()) if long_password else password"
            return (
                "import bcrypt\n"
                f"encoded = bcrypt.hashpw({pre}, bcrypt.gensalt(rounds={params['cost']}))\n"
            )
        if algorithm.startswith("pbkdf2"):
            return (
                "import hashlib, secrets, base64\n"
                "salt = secrets.token_hex(16)\n"
                f"digest = hashlib.pbkdf2_hmac('{algorithm.split('_', 1)[1]}', password, salt.encode(), {params['iterations']})\n"
            )
    if language in {"node", "javascript", "typescript"}:
        if algorithm == "argon2id":
            return (
                "import argon2 from 'argon2';\n"
                f"const encoded = await argon2.hash(password, {{ type: argon2.argon2id, memoryCost: {params['m']}, timeCost: {params['t']}, parallelism: {params['p']} }});\n"
            )
        if algorithm.startswith("bcrypt"):
            return (
                "import bcrypt from 'bcrypt';\n"
                f"const encoded = await bcrypt.hash(password, {params['cost']});\n"
            )
        if algorithm.startswith("pbkdf2"):
            return (
                "import { pbkdf2, randomBytes } from 'node:crypto';\n"
                f"const salt = randomBytes(16); const iterations = {params['iterations']};\n"
            )
        if algorithm == "scrypt":
            return (
                "import { scrypt, randomBytes } from 'node:crypto';\n"
                f"// scrypt parameters N={params['N']}, r={params['r']}, p={params['p']}\n"
            )
    if language in {"php", "laravel"}:
        if algorithm == "argon2id":
            return (
                "$hash = password_hash($password, PASSWORD_ARGON2ID, [\n"
                f"  'memory_cost' => {params['m']}, 'time_cost' => {params['t']}, 'threads' => {params['p']},\n"
                "]);\n"
            )
        if algorithm.startswith("bcrypt"):
            return f"$hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => {params['cost']}]);\n"
        if algorithm.startswith("pbkdf2"):
            return f"// Use hash_pbkdf2('sha256', $password, $salt, {params['iterations']}); and migrate to Argon2id.\n"
    if language in {"java", "spring"}:
        if algorithm == "argon2id":
            return (
                "var encoder = new Argon2PasswordEncoder(16, 32, 1, "
                f"{params['m']}, {params['t']});\n// Configure an Argon2 library-backed encoder and verify the encoded parameters.\n"
            )
        if algorithm == "bcrypt":
            return f"var encoder = new BCryptPasswordEncoder({params['cost']});\n"
        if algorithm.startswith("pbkdf2"):
            return f"// Pbkdf2PasswordEncoder with {params['iterations']} iterations; Argon2id is preferred when available.\n"
        if algorithm == "scrypt":
            return f"// SCryptPasswordEncoder with N={params['N']}, r={params['r']}, p={params['p']}.\n"
    return f"// No snippet available for {algorithm} in {language}; use the encoded format {ALGORITHM_SPECS.get(algorithm, {}).get('display', algorithm)}.\n"

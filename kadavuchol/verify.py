"""Password verification for legacy and current formats.

This module verifies a password the user already knows. It contains no
guessing, wordlists, mutation rules, or hash-recovery functionality.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from .formats import HashInfo, b64decode_lenient, detect

try:
    from passlib import hash as _phash

    apr_md5_crypt = getattr(_phash, "apr_md5_crypt", None)
    md5_crypt = getattr(_phash, "md5_crypt", None)
    sha256_crypt = getattr(_phash, "sha256_crypt", None)
    sha512_crypt = getattr(_phash, "sha512_crypt", None)
    phpass = getattr(_phash, "phpass", None)
    mysql323 = getattr(_phash, "mysql323", None)
    mysql41 = getattr(_phash, "mysql41", None)
    _PASSLIB = True
except Exception:  # pragma: no cover - dependency is pinned
    apr_md5_crypt = md5_crypt = sha256_crypt = sha512_crypt = None
    phpass = mysql323 = mysql41 = None
    _PASSLIB = False

MAX_VERIFY_PASSWORD_BYTES = 4096
MAX_ARGON2_MEMORY_KIB = 2 * 1024 * 1024
MAX_ARGON2_TIME = 64
MAX_ARGON2_PARALLELISM = 64
MAX_BCRYPT_COST = 16
MAX_PBKDF2_ITERATIONS = 50_000_000
MAX_SCRYPT_N = 1 << 22
MAX_DRUPAL_ROUNDS = 1 << 18
MAX_SCRYPT_R = 64
MAX_SCRYPT_P = 64

ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


@dataclass
class VerifyResult:
    ok: bool
    scheme: str = "unknown"
    needs_rehash: bool = False
    reasons: list[str] = field(default_factory=list)
    info: HashInfo | None = None
    note: str = ""
    variants_tried: int = 0

    def __bool__(self) -> bool:
        return self.ok


def password_variants(password: str | bytes) -> list[bytes]:
    if isinstance(password, bytes):
        return [password] if 0 < len(password) <= MAX_VERIFY_PASSWORD_BYTES else []
    if len(password) > MAX_VERIFY_PASSWORD_BYTES:
        return []
    values: list[bytes] = []
    candidates = [
        password,
        unicodedata.normalize("NFC", password),
        unicodedata.normalize("NFKC", password),
    ]
    for candidate in candidates:
        try:
            values.append(candidate.encode("utf-8")[:MAX_VERIFY_PASSWORD_BYTES])
        except UnicodeEncodeError:
            continue
    for encoding in ("latin-1", "cp1252"):
        try:
            values.append(password.encode(encoding)[:MAX_VERIFY_PASSWORD_BYTES])
        except UnicodeEncodeError:
            continue
    unique: list[bytes] = []
    seen = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            unique.append(value)
    return unique


def _const_eq(a: bytes | str, b: bytes | str) -> bool:
    if isinstance(a, str):
        a = a.encode("utf-8", "surrogatepass")
    if isinstance(b, str):
        b = b.encode("utf-8", "surrogatepass")
    return hmac.compare_digest(a, b)


def _hex_digest(name: str, data: bytes) -> str:
    return hashlib.new(name, data).hexdigest()


def _b64_decode_many(text: str) -> list[bytes]:
    out: list[bytes] = []
    for decoder in (b64decode_lenient,):
        try:
            out.append(decoder(text))
        except (binascii.Error, ValueError):
            pass
    try:
        out.append(bytes.fromhex(text))
    except ValueError:
        pass
    unique: list[bytes] = []
    for value in out:
        if value not in unique:
            unique.append(value)
    return unique


def _scrypt(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes | None:
    if n < 2 or n > MAX_SCRYPT_N or r < 1 or r > MAX_SCRYPT_R or p < 1 or p > MAX_SCRYPT_P:
        return None
    memory = 128 * n * r
    if memory > 2 * 1024 * 1024 * 1024:
        return None
    try:
        return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, dklen=dklen, maxmem=max(64 * 1024 * 1024, memory * 2))
    except (ValueError, MemoryError, OverflowError):
        return None


def _pbkdf2(password: bytes, salt: bytes, iterations: int, dklen: int, prf: str = "sha256") -> bytes | None:
    if iterations < 1 or iterations > MAX_PBKDF2_ITERATIONS:
        return None
    try:
        return hashlib.pbkdf2_hmac(prf, password, salt, iterations, dklen=dklen)
    except (ValueError, MemoryError, OverflowError):
        return None


def _argon2_verify(encoded: str, password: bytes, info: HashInfo) -> bool:
    params = info.params or {}
    if int(params.get("m", 0)) > MAX_ARGON2_MEMORY_KIB:
        return False
    if int(params.get("t", 0)) > MAX_ARGON2_TIME:
        return False
    if int(params.get("p", 0)) > MAX_ARGON2_PARALLELISM:
        return False
    try:
        import argon2

        argon2.PasswordHasher().verify(encoded, password)
        return True
    except Exception:
        return False


def _bcrypt_verify(encoded: str, password: bytes, cost: int | None = None) -> bool:
    if cost is not None and (cost < 4 or cost > MAX_BCRYPT_COST):
        return False
    try:
        import bcrypt

        normalized = encoded.encode("ascii")
        if normalized.startswith(b"$2y$") or normalized.startswith(b"$2x$"):
            normalized = b"$2b$" + normalized[4:]
        elif normalized.startswith(b"$2$"):
            normalized = b"$2b$" + normalized[3:]
        return bcrypt.checkpw(password[:72], normalized)
    except Exception:
        return False


def _passlib_verify(handler: Any, password: bytes, encoded: str) -> bool:
    if not _PASSLIB or handler is None:
        return False
    try:
        return bool(handler.verify(password, encoded))
    except Exception:
        return False


def _drupal7_verify(info: HashInfo, password: bytes) -> bool:
    salt = info.meta.get("salt") or info.salt
    count = info.meta.get("count")
    if not salt or not count:
        return False
    try:
        rounds = 1 << ITOA64.index(count)
    except ValueError:
        return False
    if rounds > MAX_DRUPAL_ROUNDS:
        return False
    digest = hashlib.sha512(salt.encode("utf-8") + password).digest()
    for _ in range(rounds):
        digest = hashlib.sha512(digest + password).digest()
    encoded = _itoa64_little(digest)
    expected = info.digest or ""
    if len(expected) < len(encoded):
        return _const_eq(encoded[: len(expected)], expected)
    return _const_eq(encoded, expected)


def _itoa64_little(data: bytes) -> str:
    out: list[str] = []
    for offset in range(0, len(data), 3):
        value = data[offset]
        if offset + 1 < len(data):
            value |= data[offset + 1] << 8
        if offset + 2 < len(data):
            value |= data[offset + 2] << 16
        out.append(ITOA64[value & 0x3F])
        out.append(ITOA64[(value >> 6) & 0x3F])
        out.append(ITOA64[(value >> 12) & 0x3F])
        out.append(ITOA64[(value >> 18) & 0x3F])
    return "".join(out)[: (len(data) * 8 + 5) // 6]


def _mysql_old(password: bytes) -> str:
    if _PASSLIB:
        try:
            return mysql323.hash(password)
        except Exception:
            pass
    nr = 1345345333
    add = 7
    nr2 = 0x12345671
    for byte in password:
        if byte in (0x20, 0x09):
            continue
        nr = (nr ^ (((nr & 63) + add) * byte) + (nr << 8)) & 0xFFFFFFFF
        nr2 = (nr2 + ((nr2 << 8) ^ nr)) & 0xFFFFFFFF
        add = (add + byte) & 0xFFFFFFFF
    return f"{nr & 0x7FFFFFFF:08x}{nr2 & 0x7FFFFFFF:08x}"


def _verify_ldap(info: HashInfo, password: bytes) -> bool:
    scheme = info.scheme
    if scheme == "ldap_cleartext":
        return False
    if scheme == "ldap_crypt" or scheme.startswith("ldap_crypt_"):
        inner = info.meta.get("inner")
        return verify_parsed(inner, password).ok if inner else False
    if scheme in {"ldap_pbkdf2", "ldap_pbkdf2_sha256", "ldap_pbkdf2_sha512"}:
        algorithm = info.algorithm.replace("pbkdf2_", "")
        prf = algorithm if algorithm in {"sha1", "sha256", "sha512"} else "sha256"
        iterations = int(info.params.get("iterations") or 0)
        if not iterations or not info.salt:
            return False
        salt_bytes = _first_decodable(info.salt)
        digests = _b64_decode_many(info.digest or "")
        if not salt_bytes or not digests:
            return False
        for digest in digests:
            computed = _pbkdf2(password, salt_bytes, iterations, len(digest), prf)
            if computed and _const_eq(computed, digest):
                return True
        return False
    if scheme.startswith("ldap_argon2"):
        inner = info.meta.get("inner")
        return verify_parsed(inner, password).ok if inner else False
    if scheme == "ldap_scrypt":
        inner = info.meta.get("inner")
        return verify_parsed(inner, password).ok if inner else False
    algorithm = info.algorithm
    if algorithm not in {"md5", "sha1", "sha256", "sha512"}:
        return False
    salted = bool(info.meta.get("salted"))
    salt = info.salt_bytes or b""
    digest = info.digest_bytes
    if digest is None:
        return False
    if salted:
        computed = hashlib.new(algorithm, password + salt).digest()
    else:
        computed = hashlib.new(algorithm, password).digest()
    return _const_eq(computed, digest)


def _first_decodable(text: str) -> bytes | None:
    for value in _b64_decode_many(text):
        return value
    return None


def _verify_aspnet(info: HashInfo, password: bytes) -> bool:
    salt = info.salt_bytes
    digest = info.digest_bytes
    prf = str(info.meta.get("prf") or "sha1")
    iterations = int(info.meta.get("iterations") or 0)
    if not salt or not digest or not iterations:
        return False
    computed = _pbkdf2(password, salt, iterations, len(digest), prf)
    return bool(computed and _const_eq(computed, digest))


def _verify_django(info: HashInfo, password: bytes) -> bool:
    scheme = info.scheme
    if scheme == "django_argon2":
        inner = info.meta.get("inner")
        return verify_parsed(inner, password).ok if inner else False
    if scheme == "django_scrypt":
        salt = (info.salt or "").encode("utf-8")
        digest = b64decode_lenient(info.digest or "")
        computed = _scrypt(password, salt, int(info.params["N"]), int(info.params["r"]), int(info.params["p"]), len(digest))
        return bool(computed and _const_eq(computed, digest))
    if scheme == "django_bcrypt" or scheme == "django_bcrypt_sha256":
        inner = info.meta.get("inner")
        if not inner:
            return False
        if scheme == "django_bcrypt_sha256":
            prehashed = binascii.hexlify(hashlib.sha256(password).digest())
            return _bcrypt_verify("$" + info.raw.split("$", 2)[2].lstrip("$"), prehashed, int(inner.params.get("cost", 0)))
        encoded = "$" + info.raw.split("$", 2)[2].lstrip("$")
        return _bcrypt_verify(encoded, password, int(inner.params.get("cost", 0)))
    if scheme.startswith("django_pbkdf2_"):
        variant = scheme.rsplit("_", 1)[-1]
        salt = (info.salt or "").encode("utf-8")
        expected = b64decode_lenient(info.digest or "")
        iterations = int(info.params.get("iterations") or 0)
        computed = _pbkdf2(password, salt, iterations, len(expected), variant)
        return bool(computed and _const_eq(computed, expected))
    if scheme == "django_md5":
        computed = hashlib.md5((info.salt or "").encode("utf-8") + password).hexdigest()
        return _const_eq(computed, (info.digest or "").lower())
    if scheme == "django_sha1":
        computed = hashlib.sha1((info.salt or "").encode("utf-8") + password).hexdigest()
        return _const_eq(computed, (info.digest or "").lower())
    if scheme == "django_unsalted_md5":
        return _const_eq(hashlib.md5(password).hexdigest(), (info.digest or "").lower())
    return False


def _verify_werkzeug(info: HashInfo, password: bytes) -> bool:
    if info.scheme.startswith("werkzeug_pbkdf2"):
        variant = info.scheme.rsplit("_", 1)[-1]
        salt = (info.salt or "").encode("utf-8")
        iterations = int(info.params.get("iterations") or 0)
        try:
            expected = bytes.fromhex(info.digest or "")
        except ValueError:
            return False
        computed = _pbkdf2(password, salt, iterations, len(expected), variant)
        return bool(computed and _const_eq(computed, expected))
    if info.scheme == "werkzeug_scrypt":
        salt = (info.salt or "").encode("utf-8")
        try:
            expected = bytes.fromhex(info.digest or "")
        except ValueError:
            return False
        computed = _scrypt(password, salt, int(info.params["N"]), int(info.params["r"]), int(info.params["p"]), len(expected))
        return bool(computed and _const_eq(computed, expected))
    return False


def _verify_passlib(info: HashInfo, password: bytes) -> bool:
    if info.scheme.startswith("passlib_pbkdf2"):
        variant = info.scheme.rsplit("_", 1)[-1]
        salt = _first_decodable(info.salt or "")
        expected = _first_decodable(info.digest or "")
        iterations = int(info.params.get("iterations") or 0)
        if not salt or not expected:
            return False
        computed = _pbkdf2(password, salt, iterations, len(expected), variant)
        return bool(computed and _const_eq(computed, expected))
    if info.scheme == "passlib_scrypt":
        salt = _first_decodable(info.salt or "")
        expected = _first_decodable(info.digest or "")
        if not salt or not expected:
            return False
        computed = _scrypt(password, salt, int(info.params["N"]), int(info.params["r"]), int(info.params["p"]), len(expected))
        return bool(computed and _const_eq(computed, expected))
    return False


def _verify_spring(info: HashInfo, password: bytes) -> bool:
    scheme = info.scheme
    if scheme == "spring_noop":
        return False
    if scheme in {"spring_sha256", "spring_sha1", "spring_md5"}:
        algorithm = info.algorithm
        expected_values = _b64_decode_many(info.digest or "")
        salt = info.salt or ""
        candidates: list[bytes] = []
        if salt:
            candidates.extend([salt.encode("utf-8") + password, password + salt.encode("utf-8")])
        else:
            candidates.append(password)
        for candidate in candidates:
            computed = hashlib.new(algorithm, candidate).digest()
            if any(_const_eq(computed, expected) for expected in expected_values):
                return True
            if _const_eq(computed.hex(), (info.digest or "").lower()):
                return True
            if _const_eq(base64.b64encode(computed), (info.digest or "").encode()):
                return True
        return False
    if scheme == "spring_pbkdf2":
        salt = _first_decodable(info.salt or "")
        expected_values = _b64_decode_many(info.digest or "")
        iterations = int(info.params.get("iterations") or 0)
        if not salt or not expected_values:
            return False
        for expected in expected_values:
            computed = _pbkdf2(password, salt, iterations, len(expected), "sha256")
            if computed and _const_eq(computed, expected):
                return True
        return False
    if scheme == "spring_scrypt":
        salt = _first_decodable(info.salt or "")
        expected = _first_decodable(info.digest or "")
        if not salt or not expected:
            return False
        computed = _scrypt(password, salt, int(info.params["N"]), int(info.params["r"]), int(info.params["p"]), len(expected))
        return bool(computed and _const_eq(computed, expected))
    if scheme == "spring_argon2":
        inner = info.meta.get("inner")
        return verify_parsed(inner, password).ok if inner else False
    return False


def _verify_generic_salted(info: HashInfo, password: bytes) -> bool:
    salt = info.salt or ""
    algorithm = info.algorithm
    if algorithm not in {"md5", "sha1", "sha256", "sha512"}:
        return False
    expected_hex = (info.digest or "").lower()
    for salt_bytes in {salt.encode("utf-8"), _first_decodable(salt) or salt.encode("utf-8")}:
        for candidate in (salt_bytes + password, password + salt_bytes):
            computed = hashlib.new(algorithm, candidate)
            if _const_eq(computed.hexdigest(), expected_hex):
                return True
            if _const_eq(computed.digest(), _first_decodable(info.digest or "") or b""):
                return True
            try:
                if _const_eq(base64.b64encode(computed.digest()), (info.digest or "").encode()):
                    return True
            except Exception:
                pass
    return False


def _verify_mysql(info: HashInfo, password: bytes) -> bool:
    if info.scheme == "mysql_old":
        return _const_eq(_mysql_old(password).lower(), (info.raw or "").lower())
    if info.scheme == "mysql_new":
        inner = hashlib.sha1(hashlib.sha1(password).digest()).hexdigest()
        return _const_eq(("*" + inner).lower(), (info.raw or "").lower())
    return False


def _verify_plaintext(info: HashInfo, password: bytes, allow_plaintext: bool) -> bool:
    if not allow_plaintext:
        return False
    value = info.raw
    if not value:
        return False
    return any(_const_eq(password, candidate) for candidate in password_variants(value))


def _verify_kadavuchol(info: HashInfo, password: bytes, pepper_store: Any) -> tuple[bool, str]:
    if info.scheme == "kadavuchol_wrap":
        try:
            from .wrapping import verify_wrapped

            return verify_wrapped(info, password, pepper_store)
        except Exception as exc:
            return False, f"wrapped verification unavailable: {type(exc).__name__}"
    if info.scheme == "kadavuchol_pepper":
        if pepper_store is None:
            return False, "pepper store is not configured; cannot verify peppered hash"
        key = pepper_store.get(info.pepper_id or "")
        if key is None:
            return False, "pepper id is not available in the configured pepper store"
        inner = info.inner
        if inner is None:
            return False, "pepper wrapper has no inner hash"
        digest = hmac.new(key, password, hashlib.sha256).digest()
        return verify_parsed(inner, digest).ok, ""
    return False, "unknown tool-specific format"


def verify_parsed(
    info: HashInfo | None,
    password: str | bytes,
    pepper_store: Any = None,
    allow_plaintext: bool = False,
) -> VerifyResult:
    if info is None:
        return VerifyResult(False, "unknown", note="no parsed hash")
    if info.malformed or info.scheme in {"unknown", "unknown_text", "unknown_dollar", "oversized", "missing", "empty", "contains_nul", "truncated_hash"}:
        return VerifyResult(False, info.scheme, info=info, note="unsupported or malformed format")
    variants = password_variants(password)
    if not variants:
        return VerifyResult(False, info.scheme, info=info, note="password exceeds the maximum accepted length")
    scheme = info.scheme
    last_note = ""
    for index, candidate in enumerate(variants):
        ok = False
        if scheme in {"argon2id", "argon2i", "argon2d"}:
            ok = _argon2_verify(info.raw, candidate, info)
        elif scheme == "bcrypt":
            ok = _bcrypt_verify(info.raw, candidate, int(info.params.get("cost", 0)))
        elif scheme in {"md5crypt", "apr1"}:
            handler = apr_md5_crypt if scheme == "apr1" else md5_crypt
            ok = _passlib_verify(handler, candidate, info.raw)
        elif scheme in {"sha256crypt", "sha512crypt"}:
            handler = sha256_crypt if scheme == "sha256crypt" else sha512_crypt
            ok = _passlib_verify(handler, candidate, info.raw)
        elif scheme == "phpass":
            ok = _passlib_verify(phpass, candidate, info.raw)
        elif scheme == "drupal7":
            ok = _drupal7_verify(info, candidate)
        elif scheme.startswith("django_"):
            ok = _verify_django(info, candidate)
        elif scheme.startswith("werkzeug_"):
            ok = _verify_werkzeug(info, candidate)
        elif scheme.startswith("passlib_"):
            ok = _verify_passlib(info, candidate)
        elif scheme.startswith("spring_") or scheme == "spring_bcrypt":
            ok = _verify_spring(info, candidate)
        elif scheme.startswith("ldap_"):
            ok = _verify_ldap(info, candidate)
        elif scheme == "aspnet_identity_v1":
            ok = _verify_aspnet(info, candidate)
        elif scheme in {"mysql_old", "mysql_new"}:
            ok = _verify_mysql(info, candidate)
        elif scheme == "wordpress_bcrypt":
            inner = info.meta.get("inner")
            ok = _bcrypt_verify("$" + info.raw[4:], candidate, int(inner.params.get("cost", 0))) if inner else False
        elif scheme.startswith("salted_"):
            ok = _verify_generic_salted(info, candidate)
        elif scheme.startswith("generic_pbkdf2_"):
            variant = scheme.rsplit("_", 1)[-1]
            salt = _first_decodable(info.salt or "")
            expected_values = _b64_decode_many(info.digest or "")
            iterations = int(info.params.get("iterations") or 0)
            ok = False
            if salt and expected_values:
                for expected in expected_values:
                    computed = _pbkdf2(candidate, salt, iterations, len(expected), variant)
                    if computed and _const_eq(computed, expected):
                        ok = True
                        break
        elif scheme.startswith("unsalted_") or scheme.startswith("truncated_"):
            algorithm = info.algorithm
            if algorithm in {"md5", "sha1", "sha256", "sha512"}:
                computed = hashlib.new(algorithm, candidate)
                expected_hex = (info.digest or "").lower()
                ok = _const_eq(computed.hexdigest(), expected_hex)
                if not ok and scheme.endswith("_b64"):
                    expected = _first_decodable(info.digest or "")
                    ok = bool(expected and _const_eq(computed.digest(), expected))
        elif scheme in {"plaintext_suspected", "spring_noop", "ldap_cleartext"}:
            ok = _verify_plaintext(info, candidate, allow_plaintext)
        elif scheme in {"kadavuchol_pepper", "kadavuchol_wrap"}:
            ok, last_note = _verify_kadavuchol(info, candidate, pepper_store)
        else:
            last_note = "no verifier for this format"
            ok = False
        if ok:
            needs, reasons = _needs_rehash_info(info, None, pepper_store, False)
            return VerifyResult(True, scheme, needs, reasons, info, variants_tried=index + 1)
    return VerifyResult(False, scheme, info=info, note=last_note, variants_tried=len(variants))


def verify_password(
    password: str | bytes,
    encoded: str,
    pepper_store: Any = None,
    allow_plaintext: bool = False,
) -> VerifyResult:
    info = detect(encoded, allow_plaintext=allow_plaintext)
    return verify_parsed(info, password, pepper_store=pepper_store, allow_plaintext=allow_plaintext)


def _needs_rehash_info(info: HashInfo, policy: Any, pepper_store: Any, require_pepper: bool) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    scheme = info.scheme
    if scheme in {"missing", "empty", "unknown", "unknown_text", "unknown_dollar", "malformed", "contains_nul", "oversized", "plaintext_suspected", "spring_noop", "ldap_cleartext", "truncated_hash"} or info.malformed:
        return True, ["unknown, malformed, or unsafe format"]
    if scheme == "kadavuchol_wrap":
        return True, ["wrapped hash must be unwrapped to a clean hash at next login"]
    if scheme == "kadavuchol_pepper":
        current_id = getattr(pepper_store, "current_id", None) if pepper_store else None
        if pepper_store is not None and current_id and info.pepper_id != current_id:
            reasons.append("pepper id is not the current pepper")
        inner = info.inner
        if inner is not None:
            inner_needs, inner_reasons = _needs_rehash_info(inner, policy, None, False)
            reasons.extend(inner_reasons)
        return bool(reasons), reasons or []
    if info.algorithm in {"md5", "sha1", "sha256", "sha512", "mysql", "phpass", "plaintext"} and info.family in {"fast", "mysql", "phpass", "plaintext"}:
        return True, ["fast or legacy algorithm; not suitable for password storage"]
    if scheme in {"md5crypt", "apr1", "sha256crypt", "sha512crypt", "phpass", "drupal7", "mysql_old", "mysql_new"}:
        return True, ["legacy hash format; migrate to a memory-hard algorithm"]
    if scheme.startswith("unsalted_") or scheme.startswith("salted_") or scheme.startswith("truncated_"):
        return True, ["legacy fast hash; migrate"]
    if scheme.startswith("django_") and scheme not in {"django_pbkdf2_sha256", "django_pbkdf2_sha512", "django_pbkdf2_sha1", "django_bcrypt", "django_bcrypt_sha256", "django_scrypt", "django_argon2"}:
        return True, ["legacy Django hash; migrate"]
    if scheme.startswith("ldap_") and scheme not in {"ldap_pbkdf2", "ldap_pbkdf2_sha256", "ldap_pbkdf2_sha512", "ldap_argon2id", "ldap_argon2i", "ldap_argon2d", "ldap_scrypt"}:
        return True, ["legacy LDAP/Dovecot hash; migrate"]
    if scheme in {"spring_sha256", "spring_sha1", "spring_md5", "spring_pbkdf2_hex", "spring_scrypt"} and scheme != "spring_scrypt":
        return True, ["legacy Spring encoder; migrate"]
    if scheme == "spring_bcrypt":
        info = info.meta.get("inner") or info
    if scheme == "spring_pbkdf2":
        pass

    if info.algorithm == "argon2id" or scheme in {"django_argon2", "spring_argon2"}:
        algo = policy.algorithm("argon2id") if policy else None
        minimum = (algo or {}).get("minimum") or {}
        params = info.params or {}
        if info.algorithm != "argon2id":
            reasons.append("use Argon2id rather than Argon2i/Argon2d")
        if int(params.get("m", 0)) < int(minimum.get("m", 0)):
            reasons.append("Argon2id memory below policy minimum")
        if int(params.get("t", 0)) < int(minimum.get("t", 0)):
            reasons.append("Argon2id iterations below policy minimum")
        if int(params.get("p", 0)) < int(minimum.get("p", 0)):
            reasons.append("Argon2id parallelism below policy minimum")
        if info.version is not None and info.version < 19:
            reasons.append("Argon2 version is older than v=19")
    elif info.algorithm == "scrypt" or scheme == "spring_scrypt":
        algo = policy.algorithm("scrypt") if policy else None
        minimum = (algo or {}).get("minimum") or {}
        params = info.params or {}
        if not params:
            reasons.append("scrypt parameters are not present in the stored hash")
        if int(params.get("N", 0)) < int(minimum.get("N", 0)):
            reasons.append("scrypt N below policy minimum")
        if int(params.get("r", 0)) < int(minimum.get("r", 0)):
            reasons.append("scrypt r below policy minimum")
        if int(params.get("p", 0)) < int(minimum.get("p", 0)):
            reasons.append("scrypt p below policy minimum")
    elif info.algorithm == "bcrypt" or scheme in {"bcrypt", "django_bcrypt", "django_bcrypt_sha256", "wordpress_bcrypt", "spring_bcrypt"}:
        algo = policy.algorithm("bcrypt") if policy else None
        minimum = (algo or {}).get("minimum") or {}
        cost = int((info.params or {}).get("cost", 0))
        if cost < int(minimum.get("cost", 0)):
            reasons.append("bcrypt work factor below policy minimum")
        if info.variant in {"2", "2x"}:
            reasons.append("legacy bcrypt prefix")
    elif info.algorithm in {"pbkdf2_sha256", "pbkdf2_sha512", "pbkdf2_sha1"}:
        algo = policy.algorithm(info.algorithm) if policy else None
        minimum = (algo or {}).get("minimum") or {}
        iterations = int((info.params or {}).get("iterations", 0))
        if not iterations:
            reasons.append("PBKDF2 iteration count is not present in the stored hash")
        elif iterations < int(minimum.get("iterations", 0)):
            reasons.append("PBKDF2 iteration count below policy minimum")
        if info.algorithm == "pbkdf2_sha1":
            reasons.append("PBKDF2-HMAC-SHA1 is legacy; migrate")
    if scheme == "aspnet_identity_v1":
        algo = policy.algorithm("pbkdf2_sha256") if policy else None
        minimum = (algo or {}).get("minimum") or {}
        if int((info.params or {}).get("iterations", 0)) < int(minimum.get("iterations", 0)):
            reasons.append("ASP.NET Identity iteration count below policy minimum")
    if require_pepper and pepper_store is not None and info.scheme != "kadavuchol_pepper" and scheme != "kadavuchol_wrap":
        reasons.append("hash is not peppered but a pepper is configured")
    return bool(reasons), reasons


def needs_rehash(
    encoded: str | HashInfo,
    policy: Any,
    pepper_store: Any = None,
    require_pepper: bool = False,
) -> bool:
    return needs_rehash_reasons(encoded, policy, pepper_store, require_pepper)[0]


def needs_rehash_reasons(
    encoded: str | HashInfo,
    policy: Any,
    pepper_store: Any = None,
    require_pepper: bool = False,
) -> tuple[bool, list[str]]:
    info = encoded if isinstance(encoded, HashInfo) else detect(encoded)
    return _needs_rehash_info(info, policy, pepper_store, require_pepper)


_dummy_cache: dict[str, str] = {}


def dummy_hash(policy: Any = None) -> str:
    """Return a synthetic hash used to equalise timing for unknown accounts."""
    key = "default"
    if key in _dummy_cache:
        return _dummy_cache[key]
    from .hashing import hash_password

    params = policy.recommended("argon2id") if policy else {"m": 19456, "t": 2, "p": 1}
    if not params:
        params = {"m": 19456, "t": 2, "p": 1}
    value = hash_password("kadavuchol-dummy-password-not-secret", "argon2id", params)
    _dummy_cache[key] = value
    return value


def dummy_verify(password: str | bytes, policy: Any = None) -> None:
    verify_password(password, dummy_hash(policy))

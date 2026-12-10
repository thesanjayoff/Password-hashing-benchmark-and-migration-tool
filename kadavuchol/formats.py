"""Format detection and parameter parsing. Never cracks or recovers passwords."""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from typing import Any

MAX_INPUT = 8192
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
PRINTABLE_RE = re.compile(r"^[\x20-\x7e]+$")

ARGON2_RE = re.compile(
    r"^\$(argon2(?:id|i|d))(?:\$v=(\d+))?\$m=(\d+),t=(\d+),p=(\d+)\$([^$]+)\$([^$]+)$"
)
BCRYPT_RE = re.compile(r"^\$(2[abxy]?)\$(\d{2})\$([./A-Za-z0-9]{53})$")
MD5CRYPT_RE = re.compile(r"^\$(1|apr1)\$([^$]{1,8})\$([./A-Za-z0-9]{22})$")
SHACRYPT_RE = re.compile(r"^\$(5|6)\$(?:rounds=(\d+)\$)?([^$]{1,16})\$([./A-Za-z0-9]{43}|[./A-Za-z0-9]{86})$")
PHPASS_RE = re.compile(r"^\$([PH])\$([./A-Za-z0-9])([./A-Za-z0-9]{8})([./A-Za-z0-9]{22})$")
DRUPAL7_RE = re.compile(r"^\$S\$([./A-Za-z0-9])([./A-Za-z0-9]{8})([./A-Za-z0-9]{43,86})$")
LDAP_RE = re.compile(r"^\{([A-Za-z0-9_-]+)\}(.*)$", re.S)
DJANGO_PBKDF2_RE = re.compile(r"^pbkdf2_(sha256|sha512|sha1)\$(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)$")
DJANGO_BCRYPT_RE = re.compile(r"^bcrypt(_sha256)?\$(\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53})$")
DJANGO_SCRYPT_RE = re.compile(r"^scrypt\$(\d+)\$([^$]+)\$(\d+)\$(\d+)\$([A-Za-z0-9+/=]+)$")
DJANGO_SCRYPT_LN_RE = re.compile(r"^scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)$")
DJANGO_MD5_RE = re.compile(r"^md5\$([^$]+)\$([0-9a-fA-F]{32})$")
DJANGO_SHA1_RE = re.compile(r"^sha1\$([^$]+)\$([0-9a-fA-F]{40})$")
DJANGO_UNSALTED_RE = re.compile(r"^unsalted_(md5|sha1)\$([0-9a-fA-F]+)$")
WERKZEUG_PBKDF2_RE = re.compile(r"^pbkdf2:(sha256|sha512|sha1)(?::(\d+))?\$([^$]+)\$([0-9a-fA-F]+)$")
WERKZEUG_SCRYPT_RE = re.compile(r"^scrypt:(\d+):(\d+):(\d+)\$([^$]+)\$([0-9a-fA-F]+)$")
PASSLIB_PBKDF2_RE = re.compile(r"^\$pbkdf2-(sha1|sha256|sha512)\$(\d+)\$([^$]+)\$([^$]+)$")
PASSLIB_SCRYPT_RE = re.compile(r"^\$scrypt\$(?:ln=(\d+),r=(\d+),p=(\d+)|N=(\d+),r=(\d+),p=(\d+))\$([^$]+)\$([^$]+)$")
MYSQL_NEW_RE = re.compile(r"^\*[0-9A-Fa-f]{40}$")
MYSQL_OLD_RE = re.compile(r"^[0-9A-Fa-f]{16}$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
SPRING_SCrypt_RE = re.compile(r"^\$([0-9a-fA-F]+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$")
GENERIC_SALTED_RE = re.compile(r"^(md5|sha1|sha256|sha512|pbkdf2|pbkdf2_sha256|pbkdf2_sha512)\$(.+)$")
SALT_DIGEST_RE = re.compile(r"^([^$:]{1,64})[$:]([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
SALT_B64_DIGEST_RE = re.compile(r"^([^$:]{1,64})[$:]([A-Za-z0-9+/=]{22,90})$")

KADAVUCHOL_PEPPER_RE = re.compile(r"^\$?kadavuchol\$v1\$([A-Za-z0-9_.-]+)\$(.+)$")
KADAVUCHOL_WRAP_RE = re.compile(r"^\$?kadavuchol\$wrap\$(\d+)\$([A-Za-z0-9_-]+)\$(.+)$")


def b64decode_lenient(text: str) -> bytes:
    text = text.strip().replace("-", "+").replace("_", "/").replace(".", "+")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text, validate=False)


def b64encode_nopad(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


@dataclass
class HashInfo:
    scheme: str
    family: str
    algorithm: str
    raw: str = field(default="", repr=False)
    variant: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    salt: str | None = None
    digest: str | None = None
    salt_bytes: bytes | None = field(default=None, repr=False)
    digest_bytes: bytes | None = field(default=None, repr=False)
    version: int | None = None
    pepper_id: str | None = None
    inner: "HashInfo | None" = None
    risk: str = "unknown"
    malformed: bool = False
    truncated: bool = False
    notes: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def known(self) -> bool:
        return self.scheme not in {"unknown", "missing", "empty"}

    @property
    def is_modern(self) -> bool:
        return self.algorithm in {"argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "pbkdf2_sha512"}

    @property
    def length(self) -> int:
        return len(self.raw)

    def masked(self) -> str:
        if self.scheme in {"missing", "empty"}:
            return ""
        if self.scheme == "plaintext_suspected":
            return "[redacted suspected plaintext]"
        prefix = self.raw[:7] if self.raw.startswith("$") else self.raw[:3]
        return f"{prefix}...<{len(self.raw)} chars>"

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "family": self.family,
            "algorithm": self.algorithm,
            "variant": self.variant,
            "params": self.params,
            "salt_present": self.salt is not None,
            "digest_length": len(self.digest) if self.digest else None,
            "version": self.version,
            "pepper_id": self.pepper_id,
            "risk": self.risk,
            "malformed": self.malformed,
            "truncated": self.truncated,
            "notes": list(self.notes),
            "masked": self.masked(),
        }


def _info(scheme: str, family: str, algorithm: str, raw: str, **kwargs: Any) -> HashInfo:
    return HashInfo(scheme=scheme, family=family, algorithm=algorithm, raw=raw, **kwargs)


def _malformed(raw: str, scheme: str, family: str, algorithm: str, note: str) -> HashInfo:
    return _info(scheme, family, algorithm, raw, malformed=True, risk="high", notes=[note])


def _detect_argon2(value: str) -> HashInfo | None:
    match = ARGON2_RE.match(value)
    if not match:
        if value.startswith("$argon2"):
            return _malformed(value, "argon2_unknown", "argon2", "argon2id", "Argon2 prefix but unparsable parameters")
        return None
    kind, version, m, t, p, salt, digest = match.groups()
    alg = kind if kind in {"argon2i", "argon2d", "argon2id"} else "argon2id"
    try:
        salt_b = b64decode_lenient(salt)
        digest_b = b64decode_lenient(digest)
    except (binascii.Error, ValueError):
        return _malformed(value, kind, "argon2", alg, "Argon2 salt or hash is not valid base64")
    notes: list[str] = []
    if alg != "argon2id":
        notes.append("Argon2i/Argon2d are not the recommended hybrid variant; migrate to Argon2id")
    if version and int(version) < 19:
        notes.append("old Argon2 version; rehash with v=19")
    return _info(
        kind,
        "argon2",
        alg,
        value,
        variant=kind,
        params={"m": int(m), "t": int(t), "p": int(p)},
        salt=salt,
        digest=digest,
        salt_bytes=salt_b,
        digest_bytes=digest_b,
        version=int(version) if version else None,
        risk="low" if alg == "argon2id" and int(m) >= 19456 and int(t) >= 2 else "medium",
        notes=notes,
    )


def _detect_bcrypt(value: str, scheme: str = "bcrypt", raw: str | None = None, prefix_note: str | None = None) -> HashInfo | None:
    match = BCRYPT_RE.match(value)
    if not match:
        if value.startswith("$2"):
            return _malformed(value, "bcrypt_malformed", "bcrypt", "bcrypt", "bcrypt prefix but unparsable encoding")
        return None
    variant, cost, body = match.groups()
    notes = []
    if prefix_note:
        notes.append(prefix_note)
    if variant == "2x":
        notes.append("$2x$ is a legacy buggy prefix; verify as bcrypt 2b but prioritise migration")
    if variant == "2":
        notes.append("ancient $2$ prefix; migrate")
    if int(cost) < 10:
        notes.append("work factor below current minimum")
    return _info(
        scheme,
        "bcrypt",
        "bcrypt",
        raw or value,
        variant=f"2{variant.lstrip('2')}" if variant != "2" else "2",
        params={"cost": int(cost)},
        salt=body[:22],
        digest=body[22:],
        digest_bytes=body[22:].encode("ascii"),
        version=2 if variant == "2" else None,
        risk="low" if int(cost) >= 10 else "high",
        notes=notes,
        meta={"bcrypt_prefix": f"$2{variant.lstrip('2')}$" if variant != "2" else "$2$", "cost": int(cost), "salt": body[:22]},
    )


def _detect_md5crypt(value: str) -> HashInfo | None:
    match = MD5CRYPT_RE.match(value)
    if not match:
        if value.startswith("$1$") or value.startswith("$apr1$"):
            return _malformed(value, "md5crypt_malformed", "md5crypt", "md5", "MD5-crypt prefix but unparsable body")
        return None
    magic, salt, digest = match.groups()
    scheme = "apr1" if magic == "apr1" else "md5crypt"
    return _info(
        scheme,
        "md5crypt",
        "md5",
        value,
        params={"rounds": 1000},
        salt=salt,
        digest=digest,
        risk="high",
        notes=["fast MD5-based crypt; migrate"],
        meta={"salt": salt, "magic": magic},
    )


def _detect_shacrypt(value: str) -> HashInfo | None:
    match = SHACRYPT_RE.match(value)
    if not match:
        if value.startswith("$5$") or value.startswith("$6$"):
            return _malformed(value, "shacrypt_malformed", "shacrypt", "sha512", "SHA-crypt prefix but unparsable body")
        return None
    kind, rounds, salt, digest = match.groups()
    algorithm = "sha256" if kind == "5" else "sha512"
    return _info(
        "sha256crypt" if kind == "5" else "sha512crypt",
        "shacrypt",
        algorithm,
        value,
        params={"rounds": int(rounds) if rounds else 5000},
        salt=salt,
        digest=digest,
        risk="high",
        notes=["SHA-crypt is not memory-hard; migrate"],
        meta={"salt": salt, "rounds": int(rounds) if rounds else 5000},
    )


def _detect_phpass(value: str) -> HashInfo | None:
    match = PHPASS_RE.match(value)
    if not match:
        if value.startswith("$P$") or value.startswith("$H$"):
            return _malformed(value, "phpass_malformed", "phpass", "phpass", "phpass prefix but unparsable body")
        return None
    ident, count, salt, digest = match.groups()
    alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    try:
        log2 = alphabet.index(count[0])
    except ValueError:
        log2 = 10
    rounds = 1 << log2
    return _info(
        "phpass",
        "phpass",
        "phpass",
        value,
        variant="portable" if ident == "P" else "phpbb",
        params={"rounds": rounds},
        salt=salt,
        digest=digest,
        risk="high",
        notes=["phpass uses MD5 loops and is not memory-hard; migrate"],
        meta={"salt": salt, "count": count, "ident": ident},
    )


def _detect_drupal7(value: str) -> HashInfo | None:
    match = DRUPAL7_RE.match(value)
    if not match:
        if value.startswith("$S$"):
            return _malformed(value, "drupal7_malformed", "drupal7", "sha512", "Drupal 7 hash prefix but unparsable body")
        return None
    count, salt, digest = match.groups()
    alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    try:
        rounds = 1 << alphabet.index(count)
    except ValueError:
        rounds = 16384
    return _info(
        "drupal7",
        "drupal7",
        "sha512",
        value,
        params={"rounds": rounds},
        salt=salt,
        digest=digest,
        risk="high",
        notes=["Drupal 7 SHA-512 crypt is not memory-hard; migrate"] + (["stored hash is truncated to the Drupal column width; verification compares the stored prefix"] if len(digest) < 86 else []),
        meta={"salt": salt, "count": count, "rounds": rounds, "stored_chars": len(digest)},
        truncated=len(digest) < 86,
    )


def _detect_django(value: str) -> HashInfo | None:
    match = DJANGO_PBKDF2_RE.match(value)
    if match:
        variant, iterations, salt, digest = match.groups()
        return _info(
            f"django_pbkdf2_{variant}",
            "django",
            f"pbkdf2_{variant}",
            value,
            variant=variant,
            params={"iterations": int(iterations)},
            salt=salt,
            digest=digest,
            risk="medium" if variant == "sha1" else "low",
            notes=["Django PBKDF2; compare iterations against current policy"],
            meta={"salt": salt},
        )
    match = DJANGO_BCRYPT_RE.match(value)
    if match:
        sha256_wrapped, inner = match.groups()
        bcrypt_info = _detect_bcrypt(inner)
        if bcrypt_info:
            return _info(
                "django_bcrypt_sha256" if sha256_wrapped else "django_bcrypt",
                "django",
                "bcrypt",
                value,
                variant="bcrypt_sha256" if sha256_wrapped else "bcrypt",
                params=bcrypt_info.params,
                salt=bcrypt_info.salt,
                digest=bcrypt_info.digest,
                risk=bcrypt_info.risk,
                notes=["Django bcrypt wrapper; long passwords are SHA-256 prehashed before bcrypt" if sha256_wrapped else "Django bcrypt"],
                meta={"inner": bcrypt_info, "bcrypt_sha256": bool(sha256_wrapped)},
            )
    match = DJANGO_SCRYPT_RE.match(value)
    if match:
        n_raw, salt, r, p, digest = match.groups()
        return _info(
            "django_scrypt",
            "django",
            "scrypt",
            value,
            params={"N": int(n_raw), "r": int(r), "p": int(p)},
            salt=salt,
            digest=digest,
            risk="low",
            meta={"salt": salt, "N": int(n_raw), "r": int(r), "p": int(p)},
        )
    match = DJANGO_SCRYPT_LN_RE.match(value)
    if match:
        ln, r, p, salt, digest = match.groups()
        return _info(
            "django_scrypt",
            "django",
            "scrypt",
            value,
            params={"N": 1 << int(ln), "r": int(r), "p": int(p)},
            salt=salt,
            digest=digest,
            risk="low",
            notes=["non-standard ln= scrypt encoding observed in some forks"],
            meta={"salt": salt, "ln": int(ln), "r": int(r), "p": int(p)},
        )
    match = DJANGO_MD5_RE.match(value)
    if match:
        salt, digest = match.groups()
        return _info(
            "django_md5",
            "django",
            "md5",
            value,
            params={},
            salt=salt,
            digest=digest,
            risk="critical",
            notes=["legacy Django MD5; unsalted-strength and fast"],
            meta={"salt": salt},
        )
    match = DJANGO_SHA1_RE.match(value)
    if match:
        salt, digest = match.groups()
        return _info(
            "django_sha1",
            "django",
            "sha1",
            value,
            params={},
            salt=salt,
            digest=digest,
            risk="critical",
            notes=["legacy Django SHA-1; fast"],
            meta={"salt": salt},
        )
    match = DJANGO_UNSALTED_RE.match(value)
    if match:
        algorithm, digest = match.groups()
        return _info(
            f"django_unsalted_{algorithm}",
            "django",
            algorithm,
            value,
            params={},
            salt=None,
            digest=digest,
            risk="critical",
            notes=["unsalted legacy Django hash"],
            meta={"salt": None},
        )
    if value.startswith("pbkdf2_") or value.startswith("bcrypt") or value.startswith("scrypt$") or value.startswith("argon2$"):
        if value.startswith("argon2$"):
            inner = value[len("argon2$"):]
            info = _detect_argon2(inner)
            if info:
                return _info(
                    "django_argon2",
                    "django",
                    info.algorithm,
                    value,
                    params=info.params,
                    salt=info.salt,
                    digest=info.digest,
                    version=info.version,
                    risk=info.risk,
                    meta={"inner": info},
                )
        return _malformed(value, "django_malformed", "django", "unknown", "Django-style prefix but unparsable encoding")
    return None


def _detect_werkzeug(value: str) -> HashInfo | None:
    match = WERKZEUG_PBKDF2_RE.match(value)
    if match:
        variant, iterations, salt, digest = match.groups()
        return _info(
            f"werkzeug_pbkdf2_{variant}",
            "werkzeug",
            f"pbkdf2_{variant}",
            value,
            params={"iterations": int(iterations) if iterations else 260000},
            salt=salt,
            digest=digest,
            risk="medium" if variant == "sha1" else "low",
            meta={"salt": salt},
        )
    match = WERKZEUG_SCRYPT_RE.match(value)
    if match:
        n, r, p, salt, digest = match.groups()
        return _info(
            "werkzeug_scrypt",
            "werkzeug",
            "scrypt",
            value,
            params={"N": int(n), "r": int(r), "p": int(p)},
            salt=salt,
            digest=digest,
            risk="low",
            meta={"salt": salt},
        )
    if value.startswith("pbkdf2:") or value.startswith("scrypt:"):
        return _malformed(value, "werkzeug_malformed", "werkzeug", "unknown", "Werkzeug-style prefix but unparsable encoding")
    return None


def _detect_passlib(value: str) -> HashInfo | None:
    match = PASSLIB_PBKDF2_RE.match(value)
    if match:
        variant, iterations, salt, digest = match.groups()
        return _info(
            f"passlib_pbkdf2_{variant}",
            "passlib",
            f"pbkdf2_{variant}",
            value,
            params={"iterations": int(iterations)},
            salt=salt,
            digest=digest,
            risk="medium" if variant == "sha1" else "low",
            meta={"salt": salt},
        )
    match = PASSLIB_SCRYPT_RE.match(value)
    if match:
        ln, r1, p1, n_raw, r2, p2, salt, digest = match.groups()
        params = {"N": 1 << int(ln), "r": int(r1), "p": int(p1)} if ln else {"N": int(n_raw), "r": int(r2), "p": int(p2)}
        return _info(
            "passlib_scrypt",
            "passlib",
            "scrypt",
            value,
            params=params,
            salt=salt,
            digest=digest,
            risk="low",
            meta={"salt": salt},
        )
    if value.startswith("$pbkdf2-") or value.startswith("$scrypt$"):
        return _malformed(value, "passlib_malformed", "passlib", "unknown", "passlib prefix but unparsable encoding")
    return None


def _detect_spring(value: str) -> HashInfo | None:
    match = LDAP_RE.match(value)
    if not match:
        return None
    kind, payload = match.groups()
    upper = kind.upper()
    if upper == "NOOP":
        return _info("spring_noop", "spring", "plaintext", value, risk="critical", notes=["plaintext credential in Spring {noop} format"], meta={"plaintext": True})
    if upper == "BCRYPT" and payload.startswith("$2"):
        base = _detect_bcrypt(payload)
        if base:
            return _info("spring_bcrypt", "spring", "bcrypt", value, params=base.params, salt=base.salt, digest=base.digest, risk=base.risk, meta={"inner": base})
        return _malformed(value, "spring_bcrypt_malformed", "spring", "bcrypt", "Spring bcrypt prefix with malformed body")
    if upper in {"SHA256", "SHA1", "MD5"}:
        algorithm = {"SHA256": "sha256", "SHA1": "sha1", "MD5": "md5"}[upper]
        if "$" in payload:
            salt, digest = payload.split("$", 1)
            if re.fullmatch(r"[0-9a-fA-F]+", digest):
                return _info(f"spring_{algorithm}", "spring", algorithm, value, salt=salt, digest=digest, risk="high", notes=["legacy Spring message digest; migrate"], meta={"salt": salt})
        elif re.fullmatch(r"[0-9a-fA-F]+", payload):
            return _info(f"spring_{algorithm}", "spring", algorithm, value, digest=payload, risk="high", notes=["legacy Spring message digest without embedded salt metadata; parameters may live in application config"], meta={"salt": None})
        return None
    if upper == "PBKDF2":
        parts = payload.split("$")
        try:
            if len(parts) >= 3 and parts[0].isdigit():
                return _info("spring_pbkdf2", "spring", "pbkdf2_sha256", value, params={"iterations": int(parts[0])}, salt=parts[1], digest=parts[2], risk="medium", notes=["Spring PBKDF2; confirm PRF and iterations in configuration"], meta={"salt": parts[1]})
        except (ValueError, IndexError):
            pass
        return _info("spring_pbkdf2_hex", "spring", "pbkdf2_sha256", value, digest=payload, risk="high", notes=["Spring PBKDF2 does not embed salt/iterations here; parameters must come from the application configuration"], meta={"salt": None})
    if upper in {"ARGON2", "ARGON2ID", "ARGON2I", "ARGON2D"} and payload.startswith("$argon2"):
        base = _detect_argon2(payload)
        if base:
            return _info("spring_argon2", "spring", base.algorithm, value, params=base.params, salt=base.salt, digest=base.digest, risk=base.risk, meta={"inner": base})
    if upper == "SCRYPT" and payload.startswith("$"):
        match2 = SPRING_SCrypt_RE.match(payload)
        if match2:
            encoded_params, salt, digest = match2.groups()
            try:
                logn = int(encoded_params[0], 16)
                r = int(encoded_params[1:3], 16)
                p = int(encoded_params[3:5], 16)
                params = {"N": 1 << logn, "r": r, "p": p}
            except (ValueError, IndexError):
                params = {}
            return _info("spring_scrypt", "spring", "scrypt", value, params=params, salt=salt, digest=digest, risk="low", meta={"salt": salt})
        return _malformed(value, "spring_scrypt_malformed", "spring", "scrypt", "Spring scrypt encoding is malformed")
    return None


def _detect_ldap(value: str) -> HashInfo | None:
    match = LDAP_RE.match(value)
    if not match:
        return None
    kind, payload = match.groups()
    upper = kind.upper()
    if upper in {"CLEARTEXT", "PLAIN"}:
        return _info("ldap_cleartext", "ldap", "plaintext", value, risk="critical", notes=["plaintext credential in LDAP scheme"], meta={"plaintext": True})
    if upper == "CRYPT":
        inner = _detect_crypt_family(payload)
        if inner:
            return _info(f"ldap_crypt_{inner.scheme}", "ldap", inner.algorithm, value, params=inner.params, salt=inner.salt, digest=inner.digest, risk=inner.risk, notes=inner.notes + ["wrapped in LDAP {CRYPT}"], meta={"inner": inner})
        return _malformed(value, "ldap_crypt", "ldap", "unknown", "LDAP {CRYPT} payload is not a recognised crypt format")
    simple = {
        "SHA": ("sha1", 20),
        "SSHA": ("sha1", 20),
        "MD5": ("md5", 16),
        "SMD5": ("md5", 16),
        "SHA256": ("sha256", 32),
        "SSHA256": ("sha256", 32),
        "SHA512": ("sha512", 64),
        "SSHA512": ("sha512", 64),
    }
    if upper in simple:
        algorithm, digest_len = simple[upper]
        try:
            decoded = b64decode_lenient(payload)
        except (binascii.Error, ValueError):
            return _malformed(value, f"ldap_{upper.lower()}", "ldap", algorithm, "LDAP payload is not valid base64")
        salted = upper.startswith("S") and upper != "SHA"
        if salted:
            if len(decoded) <= digest_len:
                return _malformed(value, f"ldap_{upper.lower()}", "ldap", algorithm, "LDAP salted payload is shorter than the digest")
            digest_b, salt_b = decoded[:digest_len], decoded[digest_len:]
            salt = b64encode_nopad(salt_b)
        else:
            digest_b, salt, salt_b = decoded, None, None
        return _info(
            f"ldap_{upper.lower()}",
            "ldap",
            algorithm,
            value,
            variant="salted" if salted else "unsalted",
            salt=salt,
            digest=b64encode_nopad(digest_b),
            salt_bytes=salt_b,
            digest_bytes=digest_b,
            risk="high" if algorithm != "sha512" else "medium",
            notes=["fast LDAP hash; migrate"],
            meta={"salt": salt, "salted": salted},
        )
    if upper in {"PBKDF2", "PBKDF2-SHA256", "PBKDF2_SHA256", "PBKDF2-SHA512", "PBKDF2_SHA512"}:
        algorithm = "pbkdf2_sha512" if "512" in upper else "pbkdf2_sha256"
        parts = payload.split("$")
        params: dict[str, Any] = {}
        salt = None
        digest = None
        if len(parts) >= 3 and parts[0].isdigit():
            params["iterations"] = int(parts[0])
            salt, digest = parts[1], parts[2]
        elif len(parts) >= 2:
            salt, digest = parts[0], parts[1]
        return _info(f"ldap_{upper.lower().replace('-', '_')}", "ldap", algorithm, value, params=params, salt=salt, digest=digest, risk="medium", notes=["LDAP PBKDF2; iteration count may be configured externally"], meta={"salt": salt})
    if upper in {"ARGON2", "ARGON2ID", "ARGON2I", "ARGON2D"} and payload.startswith("$argon2"):
        base = _detect_argon2(payload)
        if base:
            return _info(f"ldap_{upper.lower()}", "ldap", base.algorithm, value, params=base.params, salt=base.salt, digest=base.digest, risk=base.risk, meta={"inner": base})
    if upper in {"SCRYPT", "SCRYPT-SHA256"} and payload.startswith("$scrypt"):
        base = _detect_passlib(payload)
        if base:
            return _info("ldap_scrypt", "ldap", "scrypt", value, params=base.params, salt=base.salt, digest=base.digest, risk=base.risk, meta={"inner": base})
    return _malformed(value, f"ldap_{upper.lower()}", "ldap", "unknown", "unrecognised or unparsable LDAP/Dovecot scheme")


def _detect_aspnet(value: str) -> HashInfo | None:
    if not value.startswith("AQAAAA"):
        return None
    try:
        raw = b64decode_lenient(value)
    except (binascii.Error, ValueError):
        return _malformed(value, "aspnet_identity_v1", "aspnet", "pbkdf2_sha256", "ASP.NET Identity marker but invalid base64")
    if len(raw) < 13 or raw[0] != 0x01:
        return _malformed(value, "aspnet_identity_v1", "aspnet", "pbkdf2_sha256", "ASP.NET Identity payload has an unsupported version or length")
    prf = raw[1]
    iterations = int.from_bytes(raw[2:6], "big")
    salt_len = int.from_bytes(raw[6:10], "big")
    if salt_len <= 0 or 10 + salt_len > len(raw):
        return _malformed(value, "aspnet_identity_v1", "aspnet", "pbkdf2_sha256", "ASP.NET Identity salt length is invalid")
    salt = raw[10:10 + salt_len]
    subkey = raw[10 + salt_len:]
    prf_name = {0: "sha1", 1: "sha256", 2: "sha512"}.get(prf, "sha256")
    algorithm = f"pbkdf2_{prf_name}" if prf_name in {"sha1", "sha256", "sha512"} else "pbkdf2_sha256"
    return _info(
        "aspnet_identity_v1",
        "aspnet",
        algorithm,
        value,
        variant=f"HMAC-{prf_name.upper()}",
        params={"iterations": iterations, "prf": prf_name},
        salt=b64encode_nopad(salt),
        digest=b64encode_nopad(subkey),
        salt_bytes=salt,
        digest_bytes=subkey,
        risk="medium" if iterations >= 100000 else "high",
        notes=["ASP.NET Identity v1 PBKDF2; check iteration count against current policy"],
        meta={"salt": salt, "prf": prf_name, "iterations": iterations},
    )


def _detect_crypt_family(value: str) -> HashInfo | None:
    return (
        _detect_bcrypt(value)
        or _detect_md5crypt(value)
        or _detect_shacrypt(value)
        or _detect_argon2(value)
        or _detect_passlib(value)
    )


def _detect_mysql(value: str) -> HashInfo | None:
    if MYSQL_NEW_RE.match(value):
        return _info("mysql_new", "mysql", "mysql", value, variant="4.1+", digest=value[1:], risk="critical", notes=["unsalted SHA1(SHA1(password)); migrate immediately"], meta={"salt": None})
    if MYSQL_OLD_RE.match(value):
        return _info("mysql_old", "mysql", "mysql", value, variant="pre-4.1", digest=value, risk="critical", notes=["unsalted 16-hex MySQL legacy hash; a 16-hex value could also be a truncated MD5, so confirm the source"], meta={"salt": None})
    return None


def _detect_plain_or_generic(value: str) -> HashInfo | None:
    if HEX_RE.match(value):
        mapping = {32: ("unsalted_md5", "md5", "critical"), 40: ("unsalted_sha1", "sha1", "critical"), 64: ("unsalted_sha256", "sha256", "critical"), 128: ("unsalted_sha512", "sha512", "high")}
        if len(value) in mapping:
            scheme, algorithm, risk = mapping[len(value)]
            notes = ["unsalted fast hash; unsuitable for passwords"]
            return _info(scheme, "fast", algorithm, value, digest=value, risk=risk, notes=notes, meta={"salt": None})
        if len(value) in {16, 24, 31, 39, 63, 95, 127}:
            scheme, algorithm = {
                24: ("truncated_hash", "unknown"),
                31: ("truncated_md5", "md5"),
                39: ("truncated_sha1", "sha1"),
                63: ("truncated_sha256", "sha256"),
                95: ("truncated_hash", "unknown"),
                127: ("truncated_sha512", "sha512"),
            }[len(value)]
            return _info(scheme, "fast", algorithm, value, risk="critical", truncated=True, notes=["hex digest has an unexpected length; possibly truncated or malformed"], meta={"salt": None})
    if B64_RE.match(value) and not value.startswith("$"):
        try:
            decoded = b64decode_lenient(value)
        except (binascii.Error, ValueError):
            decoded = b""
        mapping = {16: ("unsalted_md5_b64", "md5", "critical"), 20: ("unsalted_sha1_b64", "sha1", "critical"), 32: ("unsalted_sha256_b64", "sha256", "critical"), 64: ("unsalted_sha512_b64", "sha512", "high")}
        if len(decoded) in mapping and (value.endswith("=") or len(decoded) in (32, 64)):
            scheme, algorithm, risk = mapping[len(decoded)]
            return _info(scheme, "fast", algorithm, value, digest=value, risk=risk, notes=["base64 digest assumed; unsalted fast hash"], meta={"salt": None})
    match = GENERIC_SALTED_RE.match(value)
    if match:
        algorithm_token, rest = match.groups()
        parts = rest.split("$")
        if algorithm_token.startswith("pbkdf2"):
            if len(parts) >= 3 and parts[0].isdigit():
                variant = algorithm_token.split("_", 1)[1] if "_" in algorithm_token else "sha256"
                return _info(
                    f"generic_pbkdf2_{variant}",
                    "pbkdf2",
                    f"pbkdf2_{variant}",
                    value,
                    params={"iterations": int(parts[0])},
                    salt=parts[1],
                    digest=parts[2],
                    risk="medium",
                    notes=["generic PBKDF2 encoding; verify PRF and format against the source system"],
                    meta={"salt": parts[1]},
                )
            return _malformed(value, "pbkdf2_malformed", "pbkdf2", "pbkdf2_sha256", "PBKDF2 prefix but unparsable body")
        if len(parts) >= 2:
            salt, digest = parts[0], parts[1]
            return _info(
                f"salted_{algorithm_token}",
                "fast",
                algorithm_token,
                value,
                salt=salt,
                digest=digest,
                risk="critical" if algorithm_token in {"md5", "sha1"} else "high",
                notes=["salted fast hash; salt does not compensate for low computational cost"],
                meta={"salt": salt},
            )
        return _malformed(value, f"salted_{algorithm_token}", "fast", algorithm_token, "salted hash prefix but unparsable body")
    match = SALT_DIGEST_RE.match(value)
    if match:
        salt, digest = match.groups()
        algorithm = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(digest)]
        return _info(
            f"salted_{algorithm}",
            "fast",
            algorithm,
            value,
            salt=salt,
            digest=digest,
            risk="critical" if algorithm in {"md5", "sha1"} else "high",
            notes=["salted fast hash; migrate"],
            meta={"salt": salt},
        )
    match = SALT_B64_DIGEST_RE.match(value)
    if match:
        salt, digest = match.groups()
        try:
            decoded = b64decode_lenient(digest)
        except (binascii.Error, ValueError):
            decoded = b""
        if len(decoded) in {16, 20, 32, 64}:
            algorithm = {16: "md5", 20: "sha1", 32: "sha256", 64: "sha512"}[len(decoded)]
            return _info(
                f"salted_{algorithm}_b64",
                "fast",
                algorithm,
                value,
                salt=salt,
                digest=digest,
                risk="critical" if algorithm in {"md5", "sha1"} else "high",
                notes=["salted fast hash with base64 digest; migrate"],
                meta={"salt": salt},
            )
    return None


def _detect_kadavuchol(value: str) -> HashInfo | None:
    match = KADAVUCHOL_PEPPER_RE.match(value)
    if match:
        pepper_id, inner_raw = match.groups()
        inner = detect(inner_raw, allow_plaintext=False)
        return _info(
            "kadavuchol_pepper",
            "kadavuchol",
            inner.algorithm,
            value,
            variant="pepper",
            params=inner.params,
            salt=inner.salt,
            digest=inner.digest,
            pepper_id=pepper_id,
            inner=inner,
            risk=inner.risk,
            notes=["peppered hash; the pepper is not stored with the hash"],
            meta={"inner": inner},
        )
    match = KADAVUCHOL_WRAP_RE.match(value)
    if match:
        version, meta_token, inner_raw = match.groups()
        metadata: dict[str, Any] = {}
        try:
            metadata = json.loads(b64decode_lenient(meta_token).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, binascii.Error):
            return _malformed(value, "kadavuchol_wrap", "kadavuchol", "argon2id", "wrapped hash metadata is not valid JSON")
        inner = detect(inner_raw, allow_plaintext=False)
        legacy_scheme = str(metadata.get("legacy_scheme", "unknown"))
        return _info(
            "kadavuchol_wrap",
            "kadavuchol",
            inner.algorithm,
            value,
            variant=f"wrapped:{legacy_scheme}",
            params=inner.params,
            salt=inner.salt,
            digest=inner.digest,
            inner=inner,
            risk="medium",
            notes=[f"wrapped legacy hash ({legacy_scheme}); requires pepper to verify"],
            meta={"legacy": metadata, "inner": inner, "wrap_version": int(version)},
        )
    if value.startswith("kadavuchol$"):
        return _malformed(value, "kadavuchol_malformed", "kadavuchol", "unknown", "tool-specific prefix but unparsable encoding")
    return None


def detect(value: str | None, allow_plaintext: bool = True) -> HashInfo:
    if value is None:
        return _info("missing", "none", "none", "", risk="critical", notes=["no stored hash"])
    if value == "":
        return _info("empty", "none", "none", "", risk="critical", notes=["empty hash value"])
    if len(value) > MAX_INPUT:
        return _info("oversized", "unknown", "unknown", value[:1], risk="high", malformed=True, notes=["value exceeds input size limit; refused analysis"])
    raw = value
    stripped = value.strip()
    if stripped != value:
        value = stripped
    if "\x00" in value:
        return _info("contains_nul", "unknown", "unknown", value, risk="critical", malformed=True, notes=["value contains a NUL byte"])

    candidates = (
        _detect_kadavuchol,
        _detect_spring,
        _detect_ldap,
        _detect_argon2,
        lambda v: _detect_bcrypt(v),
        _detect_md5crypt,
        _detect_shacrypt,
        _detect_phpass,
        _detect_drupal7,
        _detect_django,
        _detect_werkzeug,
        _detect_passlib,
        _detect_aspnet,
        _detect_mysql,
        _detect_plain_or_generic,
    )
    for candidate in candidates:
        info = candidate(value)
        if info:
            if raw != value:
                info.notes.append("leading/trailing whitespace was trimmed for analysis")
            return info
    if value.startswith("$wp$"):
        inner = _detect_bcrypt("$" + value[4:])
        if inner:
            return _info("wordpress_bcrypt", "wordpress", "bcrypt", value, variant=inner.variant, params=inner.params, salt=inner.salt, digest=inner.digest, risk=inner.risk, malformed=inner.malformed, notes=["WordPress bcrypt ($wp$) wrapper"] + inner.notes, meta={"inner": inner})
    if value.startswith("$"):
        return _malformed(value, "unknown_dollar", "unknown", "unknown", "unrecognised dollar-prefixed hash")
    if PRINTABLE_RE.match(value):
        if allow_plaintext and _looks_like_plaintext(value):
            return _info("plaintext_suspected", "plaintext", "plaintext", value, risk="critical", notes=["value looks like a plaintext password (heuristic); treat as an incident and never display it"], meta={"plaintext": True})
        return _info("unknown_text", "unknown", "unknown", value, risk="high", notes=["printable value does not match a known hash format"])
    return _info("unknown", "unknown", "unknown", value, risk="high", notes=["unrecognised format"])


def _looks_like_plaintext(value: str) -> bool:
    if len(value) < 3 or len(value) > 128:
        return False
    if not PRINTABLE_RE.match(value):
        return False
    lowered = value.lower()
    if lowered in {"null", "none", "nil", "unknown", "changeme", "password", "true", "false"}:
        return True
    if any(ch in value for ch in " @!#%^&*()+=,.;'\"?<>[]{}|\\") and not value.startswith("$"):
        return True
    if value.islower() and any(ch.isalpha() for ch in value) and not HEX_RE.match(value):
        return True
    return False


def format_group(info: HashInfo) -> str:
    family = info.family
    if family in {"argon2", "bcrypt", "scrypt", "pbkdf2"}:
        return family
    if family in {"django", "spring", "ldap", "passlib", "werkzeug", "aspnet", "mysql", "phpass", "drupal7", "wordpress"}:
        return family
    if family in {"md5crypt", "shacrypt", "fast"}:
        return family
    if family in {"plaintext", "none"}:
        return family
    return "unknown"


def is_supported_scheme(info: HashInfo) -> bool:
    return info.scheme not in {
        "unknown",
        "unknown_text",
        "unknown_dollar",
        "missing",
        "empty",
        "oversized",
        "contains_nul",
        "spring_noop",
        "spring_pbkdf2_hex",
        "plaintext_suspected",
        "ldap_cleartext",
        "truncated_hash",
    }

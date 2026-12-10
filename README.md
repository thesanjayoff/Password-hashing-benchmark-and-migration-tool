# Kadavuchol

Kadavuchol is a password hashing benchmark, format audit, and migration toolkit.
It measures the cost of password hashes on the machine it runs on, audits existing
hash dumps without cracking them, recommends parameters from cited policy, and
helps teams move to a stronger hash without breaking logins.

The project is deliberately defensive: it never guesses passwords, never runs a
wordlist, never sends hashes to a third party, and never prints a full stored
hash in an audit report.

## What it does

- Benchmarks Argon2id, scrypt, bcrypt, PBKDF2, and legacy fast hashes with
  p50/p95/p99 latency, throughput, and child-process peak-memory estimates.
- Calibrates parameters to latency and memory budgets, then produces a
  cited recommendation instead of declaring a universal winner.
- Audits CSV, TSV, JSON, and JSONL user dumps. It identifies the format,
  flags weak or legacy configurations, finds duplicate hashes, and reports
  migration targets with aggregate counts by default.
- Migrates safely:
  - lazy login upgrade after a successful verification;
  - staged database column migration with a rollback backup;
  - bulk rehash only when a test fixture or staging database deliberately
    contains plaintext passwords.
- Screens new passwords against a local blocklist, account context, policy
  length, and an optional Pwned Passwords range check (off by default).
- Estimates attacker time and rental cost from clearly labelled illustrative
  reference rates. These are not measurements of your machine.
- Ships a loopback-only dashboard for benchmarking and audit reports.
- Includes Django, Flask, Node, Laravel, and Spring Security integration
  adapters. The Laravel and Spring code is source-tested here; run their
  framework tests in an environment with PHP/Composer or Maven.

## Quick start

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# Linux/macOS
# source .venv/bin/activate

python -m pip install -e ".[test]"
python -m kadavuchol --version
```

On Windows without activation:

```powershell
.\.venv\Scripts\python -m kadavuchol policy show
```

Generate and audit the synthetic demo dump:

```bash
python demo/make_demo.py
python -m kadavuchol audit demo/sample_users.csv
```

## Commands

### Policy and hashing

```bash
python -m kadavuchol policy show
python -m kadavuchol policy check
python -m kadavuchol hash --algorithm argon2id
python -m kadavuchol verify '$argon2id$...'
python -m kadavuchol inspect '$2b$12$...'
```

`hash` and `verify` read the password from a no-echo prompt, or from stdin with
`--password-stdin`. `inspect` identifies the format and never prints the full
stored value.

### Benchmark and recommendation

```bash
python -m kadavuchol benchmark \
  --algorithm argon2id --algorithm scrypt --algorithm bcrypt \
  --samples 7 --warmups 2 --out benchmark.json

python -m kadavuchol recommend --measured benchmark.json
python -m kadavuchol recommend --fips --json
```

The benchmark runs only locally. Memory is an approximate child-process peak
working set, not a claim about production RSS.

### Audit

```bash
python -m kadavuchol audit users.csv
python -m kadavuchol audit users.jsonl --column password_hash --json
python -m kadavuchol audit users.csv --show-samples
```

By default the audit is aggregate-only. `--show-samples` adds masked samples and
is intended for a trusted local terminal. The tool stops at the configured row
limit and never attempts to recover a password.

### Password screening

```bash
python -m kadavuchol screen --username alice@example.invalid
python -m kadavuchol screen --mfa
python -m kadavuchol screen --hibp
```

The local check rejects blocklisted values and account-context terms and applies
the NIST length floor. It does not impose arbitrary uppercase/symbol rules.
`--hibp` is an explicit opt-in and sends only the first five characters of a
SHA-1 digest to the Pwned Passwords range API.

### Attacker cost

```bash
python -m kadavuchol cost --compare --guesses 1e12
python -m kadavuchol cost --algorithm bcrypt \
  --params '{"cost": 12}' --guesses 1e12
```

Reference rates live in `kadavuchol/data/attacker_examples.json`. They are
illustrative, not measured by this tool, and should be replaced with sourced
figures for your hardware. No guessing job is run.

### Dashboard

```bash
python -m kadavuchol dashboard --no-open
```

The server binds only to a loopback address (`127.0.0.1`, `localhost`, or
`::1`). POST requests require the `X-Kadavuchol: 1` header, cross-origin
requests are rejected, and audit uploads are capped at 25 MiB and deleted after
processing.

API routes: `/api/state`, `/api/benchmark`, `/api/recommend`, `/api/audit`, and
`/api/health`.

## Supported stored formats

The audit and verification layer recognises:

- Argon2id, Argon2i, and Argon2d PHC strings;
- scrypt variants used by the toolkit, Werkzeug, and Django;
- bcrypt and bcrypt_sha256;
- Django PBKDF2-SHA256, PBKDF2-SHA512, MD5, SHA-1, and unsalted legacy values;
- LDAP-style `{SSHA}`, `{SHA}`, and `{MD5}` values;
- Spring `{bcrypt}`, `{pbkdf2}`, and `{argon2}` values;
- ASP.NET membership/identity formats and Drupal 7 `$S$` hashes;
- unsalted MD5, SHA-1, SHA-256, and SHA-512 values.

Weak and fast formats remain identifiable for audit purposes but are refused
for new password storage unless the caller deliberately uses the benchmark or
unsafe path.

## Policy

The bundled policy is versioned in `kadavuchol/data/policy.json`, with citations
to OWASP, RFC 9106, RFC 7914, NIST SP 800-63B, NIST SP 800-132, and related
sources. Organization overrides can be layered in without editing the bundled
file:

```bash
python -m kadavuchol --overrides org-policy.json policy show
```

Recommendations are engineering trade-offs, not a security guarantee. Measure
on the deployment host and keep parameters under review.

## Migration

### Lazy login upgrade (preferred for production)

```python
from kadavuchol.migration import verify_and_upgrade

result = verify_and_upgrade(password, stored_hash, target_algorithm="argon2id")
if result.verified and result.upgraded:
    save_new_hash(result.encoded)
```

The old password is verified first, the replacement is self-checked, and the
stored value changes only when both succeed. `upgrade_any=True` moves a strong
hash from another scheme to the target scheme once; a hash that is already on
the target scheme is left alone unless policy says it needs work.

### Staged database copy

```bash
python -m kadavuchol migrate \
  --url 'sqlite:///users.db' \
  --table users \
  --hash-column password_hash \
  --target-column password_hash_v2 \
  --mode copy \
  --backup users-backup.jsonl
```

Copy mode copies a hash into a new column for cutover testing. It does not change
the algorithm. Keep the old column readable until the cutover is verified.

### Bulk rehash (fixtures and staging only)

```bash
python -m kadavuchol migrate \
  --url 'sqlite:///fixture.db' \
  --table users \
  --hash-column password_hash \
  --target-column password_hash_v2 \
  --mode rehash \
  --password-column test_password \
  --allow-password-column \
  --backup fixture-backup.jsonl \
  --dry-run
```

Bulk rehash refuses to run without a password column and an explicit
`--allow-password-column`. Production databases normally do not have plaintext
passwords, so use lazy login upgrade instead.

### Rollback

Backups contain full stored hashes and must be protected like credentials. For a
staged migration, the backup records the target column value, so rollback uses
that same column:

```bash
python -m kadavuchol migrate \
  --url 'sqlite:///users.db' \
  --table users \
  --hash-column password_hash_v2 \
  --target-column password_hash_v2 \
  --rollback users-backup.jsonl
```

Test the rollback on a copy before running the migration.

## Framework adapters

| Runtime | Entry point | Notes |
|---|---|---|
| Django | `adapters/django_kadavuchol.py` | Hasher + `ModelBackend`; stores `kadavuchol_argon2id$...`. |
| Flask | `adapters/flask_kadavuchol.py` | Callback-based login manager; upgrades after verification. |
| Node | `adapters/node/kadavuchol.js` | scrypt target (no built-in Argon2); verifies Django PBKDF2. |
| Laravel | `adapters/laravel/` | PHP Argon2id hasher + Eloquent provider. Source-tested only. |
| Spring | `adapters/spring/` | Spring Security `PasswordEncoder`; Maven tests included. |

See each adapter's README for registration and deployment warnings.

## Evaluation

`evaluation/README.md` records one Windows 11 run and its limitations. This is
one machine's result, not a universal benchmark. Raw data is in
`evaluation/benchmark-windows-2026-12-10.json`.

## Tests

```bash
python -m pytest
node adapters/node/test.js
mvn -f adapters/spring/pom.xml test
php -l adapters/laravel/KadavucholHasher.php
```

The Python suite runs the cross-language Node checks when Node is installed and
skips the PHP/Maven checks when those runtimes are absent. The Spring adapter was
also compiled and tested directly with Java 17 and JUnit.

## Security notes

- Never commit real password dumps, peppers, or production backups.
- Audit backups contain credential-equivalent hashes; encrypt and restrict them.
- Use Argon2id unless platform or compliance constraints require otherwise.
- Do not add composition rules; screen against blocklists and encourage long
  passphrases and password managers.
- Rotate peppers only with a tested plan that can verify both old and new
  wrappers during the transition.
- Treat an unsalted fast hash as leaked-equivalent and force a reset where
  possible.
- The dashboard is a local operator tool, not a multi-user service. Do not expose
  it on a network interface.

## License

MIT. See `LICENSE`.

# Demo

`sample_users.csv` is synthetic. Its hashes came from throwaway demo passwords
that are not stored in the repository. None of the rows belongs to a real account.

Regenerate it with the same mix of formats:

```bash
python demo/make_demo.py
```

Run the aggregate-only audit:

```bash
python -m kadavuchol audit demo/sample_users.csv
```

Inspect one identified format without printing the stored value:

```bash
python -m kadavuchol inspect '$2b$12$...'
```

A useful tutorial sequence:

```bash
python -m kadavuchol policy show
python -m kadavuchol audit demo/sample_users.csv --json
python -m kadavuchol benchmark --algorithm argon2id --samples 3 --no-save
python -m kadavuchol recommend
python -m kadavuchol cost --compare --guesses 1e12
python -m kadavuchol screen --username demo01@example.invalid
python -m kadavuchol dashboard --no-open
```

The demo does not contain plaintext passwords, so the bulk `migrate --mode
rehash` path cannot be demonstrated on it. Use the lazy-upgrade tests or a
throwaway database with a deliberate plaintext fixture for that workflow.

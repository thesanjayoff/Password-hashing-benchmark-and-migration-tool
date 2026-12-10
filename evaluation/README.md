# Evaluation

This is one machine's result, not a universal ranking. Re-run the benchmark on
the deployment host before choosing parameters.

## Environment

- Windows 11, AMD64, 14 logical CPUs, 16 GiB RAM (about 4.3 GiB available during
  the run).
- Python 3.12.10, `argon2-cffi` 25.1.0, `bcrypt` 5.1.0.
- Seven measured samples plus two warmups per target, concurrency 2.
- Memory is the child-process peak working set, an approximation rather than a
  precise RSS measurement under production load.
- Raw data: `benchmark-windows-2026-12-10.json`.

## Results

| Algorithm | Parameters | p50 | p95 | Hashes/s | Peak memory |
|---|---|---:|---:|---:|---:|
| Argon2id | m=65536, t=3, p=4 | 52.8 ms | 54.1 ms | 19.24 | 68.2 MiB |
| scrypt | N=131072, r=8, p=1 | 369.0 ms | 374.3 ms | 2.73 | 128.1 MiB |
| bcrypt | cost=12 | 207.0 ms | 215.2 ms | 4.84 | 0.2 MiB |
| PBKDF2-SHA256 | 600,000 iterations | 170.9 ms | 183.2 ms | 5.79 | 0.1 MiB |
| PBKDF2-SHA512 | 210,000 iterations | 109.8 ms | 113.3 ms | 9.08 | 0.1 MiB |

## Interpretation

Using the default `recommend` budgets (p95 <= 300 ms, 512 MiB per concurrent
hash, 25 logins/s):

- Argon2id fits with substantial latency headroom and is ranked first by the
  bundled security policy.
- scrypt fits memory but **misses this run's latency budget** (374 ms p95). The
  recommendation output now says this explicitly rather than silently falling
  back to an unmeasured policy default.
- bcrypt, PBKDF2-SHA256, and PBKDF2-SHA512 fit the latency budget but are not
  memory-hard. They remain compatibility/FIPS-oriented choices.
- The measured hash rates are one process's samples, not a sizing formula. Use
  the concurrent throughput and memory figures when estimating worker counts,
  then validate under production concurrency.

## Reproduce

```bash
python -m kadavuchol benchmark \
  --algorithm argon2id --algorithm scrypt --algorithm bcrypt \
  --algorithm pbkdf2_sha256 --algorithm pbkdf2_sha512 \
  --samples 7 --warmups 2 --concurrency 2 \
  --out evaluation/benchmark-windows-2026-12-10.json

python -m kadavuchol recommend --measured evaluation/benchmark-windows-2026-12-10.json
```

## Limitations

- No GPU, container, or production web-worker run.
- Windows working-set numbers are not portable to Linux RSS.
- Seven samples give a rough p95, not a statistically strong tail estimate.
- The host had only about 4.3 GiB RAM available; concurrent memory pressure was
  not tested beyond two workers.
- This evaluation does not model real attacker dictionaries or hardware. The
  cost command uses separately labelled illustrative rates.
- No developer usability study was performed; no such result is claimed.

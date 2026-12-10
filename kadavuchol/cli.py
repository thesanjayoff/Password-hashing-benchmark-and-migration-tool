"""Command-line entry point."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import APP_NAME, __version__
from .audit import AuditOptions, audit_file, format_audit
from .benchmark import (
    BenchmarkTarget,
    benchmark_targets,
    calibrate,
    default_targets,
    load_run,
    measure_target,
    save_run,
    summary_table,
)
from .cost import CostModelError, CostReport, compare_algorithms, estimate_cost, format_cost_table, load_examples
from .config import (
    DEFAULT_AUDIT_ROW_LIMIT,
    DEFAULT_CONCURRENCY,
    DEFAULT_LATENCY_P95_MS,
    DEFAULT_LOCAL_BIND,
    DEFAULT_MEMORY_BUDGET_MIB,
)
from .formats import detect
from .hashing import HashError, hash_password, hash_for_benchmark
from .migration import (
    DbMigrationConfig,
    MigrationError,
    rollback_from_backup,
    run_database_migration,
)
from .policy import PolicyError, load_policy, policy_warnings
from .recommend import RecommendationRequest, format_report, recommend
from .screening import screen_password
from .verify import verify_password


def _read_secret(prompt: str = "Password: ", stdin: bool = False) -> str:
    if stdin:
        return sys.stdin.readline().rstrip("\r\n")
    return getpass.getpass(prompt)


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True))


def _policy(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy, args.overrides)
    if args.policy_command == "export":
        target = Path(args.output or "policy-export.json")
        policy.export(target)
        print(f"wrote {target}")
        return 0
    data = policy.to_dict()
    if args.policy_command == "show" or args.policy_command is None:
        _print_json(
            {
                "version": policy.version,
                "generated_at": policy.generated_at.isoformat() if policy.generated_at else None,
                "review_due": policy.review_due.isoformat() if policy.review_due else None,
                "stale": policy.stale_info(),
                "algorithms": {
                    name: {
                        "minimum": policy.minimum(name),
                        "recommended": policy.recommended(name),
                    }
                    for name in sorted(policy.algorithms)
                },
                "password_policy": policy.password_policy,
                "sources": [source.get("id") for source in policy.sources],
            }
        )
        return 0
    if args.policy_command == "check":
        warnings = policy_warnings(policy)
        if not warnings:
            print("policy is current and linked to its sources")
            return 0
        for warning in warnings:
            print(f"warning: {warning}")
        return 1
    return 2


def _hash(args: argparse.Namespace) -> int:
    secret = _read_secret(stdin=args.password_stdin)
    if not secret:
        print("error: empty password refused", file=sys.stderr)
        return 2
    try:
        encoded = hash_password(
            secret,
            args.algorithm,
            _parse_pairs(args.params),
            allow_unsafe=args.allow_unsafe,
        )
    except HashError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(encoded)
    return 0


def _verify(args: argparse.Namespace) -> int:
    secret = _read_secret(stdin=args.password_stdin)
    result = verify_password(secret, args.encoded)
    print(
        json.dumps(
            {
                "ok": result.ok,
                "scheme": result.scheme,
                "needs_rehash": result.needs_rehash,
                "reasons": result.reasons,
                "masked": result.info.masked() if result.info else "",
            },
            indent=2,
        )
    )
    return 0 if result.ok else 1


def _cost(args: argparse.Namespace) -> int:
    examples = load_examples(args.examples) if args.examples else None
    if args.compare:
        report = compare_algorithms(
            args.guesses,
            parallel=args.parallel,
            cost_per_hour_usd=args.cost_per_hour,
            examples=examples,
        )
    else:
        estimate = estimate_cost(
            args.algorithm,
            _parse_pairs(args.params or "{}"),
            args.guesses,
            parallel=args.parallel,
            cost_per_hour_usd=args.cost_per_hour,
            examples=examples,
        )
        report = CostReport(
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            label="single attacker cost estimate",
            assumptions={
                "guesses": args.guesses,
                "parallel_accelerators": args.parallel,
                "cost_per_hour_usd": args.cost_per_hour,
            },
            estimates=[estimate],
            limitations=(examples or load_examples()).get("limitations", []),
        )
    if args.json:
        _print_json(report.to_dict())
    else:
        print(format_cost_table(report))
    return 0


def _screen(args: argparse.Namespace) -> int:
    secret = _read_secret(stdin=args.password_stdin)
    context = [args.username] if args.username else []
    result = screen_password(
        secret,
        context=context,
        mfa=args.mfa,
        min_length=args.min_length,
        check_breach=args.hibp,
    )
    _print_json(result.to_dict())
    return 0 if result.allowed else 1


def _parse_pairs(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid JSON parameters: {exc}")
    if not isinstance(data, dict):
        raise SystemExit("parameters must be a JSON object")
    return data


def _benchmark(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy, args.overrides)
    if args.calibrate:
        selected = calibrate(
            policy=policy,
            latency_budget_ms=args.latency_budget,
            memory_budget_mib=args.memory_budget,
            algorithms=args.algorithm or ("argon2id", "scrypt", "bcrypt", "pbkdf2_sha256"),
            samples=args.samples,
            concurrency=args.concurrency,
        )
        if args.json:
            _print_json([item.to_dict() for item in selected])
        else:
            print(summary_table(selected))
        if not args.no_save:
            from .benchmark import BenchmarkRun, host_metadata  # local import keeps start-up light
            from datetime import datetime, timezone

            run = BenchmarkRun(
                created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                tool_version=__version__,
                host=host_metadata(),
                config={
                    "samples": args.samples,
                    "concurrency": args.concurrency,
                    "calibrated": True,
                    "latency_budget_ms": args.latency_budget,
                    "memory_budget_mib": args.memory_budget,
                },
                measurements=selected,
            )
            path = save_run(run, args.out)
            print(f"saved {path}")
        return 0 if all(item.verified for item in selected) else 1

    if args.algorithm:
        targets = []
        for name in args.algorithm:
            spec = policy.algorithm(name)
            if not spec:
                print(f"error: unknown algorithm {name}", file=sys.stderr)
                return 2
            params = _parse_pairs(args.params) if args.params else dict(spec.get("recommended") or {})
            targets.append(BenchmarkTarget(name, params))
    else:
        targets = default_targets(policy)
    run = benchmark_targets(
        targets,
        samples=args.samples,
        warmups=args.warmups,
        concurrency=args.concurrency,
        memory=not args.no_memory,
        progress=None if args.json else (lambda message: print(message, file=sys.stderr)),
    )
    if args.json:
        _print_json(run.to_dict())
    else:
        print(summary_table(run.measurements))
    if not args.no_save:
        path = save_run(run, args.out)
        if not args.json:
            print(f"saved {path}")
    return 0 if all(item.verified for item in run.measurements) else 1


def _recommend(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy, args.overrides)
    measurements = None
    if args.measured:
        measurements = load_run(args.measured).measurements
    request = RecommendationRequest(
        latency_budget_ms=args.latency_budget,
        memory_budget_mib=args.memory_budget,
        peak_logins_per_second=args.peak_logins,
        fips_required=args.fips,
        long_passwords=not args.no_long_passwords,
        allow_non_memory_hard=not args.memory_hard_only,
        required_algorithms=args.require or [],
    )
    report = recommend(request, policy=policy, measurements=measurements)
    if args.json:
        _print_json(report.to_dict())
    else:
        print(format_report(report))
    return 0 if report.recommendations else 1



def _audit(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy, args.overrides)
    options = AuditOptions(
        column=args.column,
        id_column=args.id_column,
        fmt=args.format,
        delimiter=args.delimiter,
        encoding=args.encoding,
        row_limit=args.limit,
        restricted=not args.show_samples,
    )
    report = audit_file(args.input, options, policy)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    if args.json:
        _print_json(report.to_dict())
    else:
        print(format_audit(report))
    return 0


def _migrate(args: argparse.Namespace) -> int:
    if args.rollback:
        restored = rollback_from_backup(
            url=args.url,
            table_name=args.table,
            id_column=args.id_column,
            hash_column=args.hash_column,
            backup_path=args.rollback,
            batch_size=args.batch_size,
        )
        payload = {"restored": restored, "backup": args.rollback}
        _print_json(payload) if args.json else print(f"restored {restored} rows from {args.rollback}")
        return 0
    if not args.target_column:
        raise MigrationError("--target-column is required for a migration run")
    config = DbMigrationConfig(
        url=args.url,
        table=args.table,
        id_column=args.id_column,
        hash_column=args.hash_column,
        target_column=args.target_column,
        target_algorithm=args.algorithm,
        target_params=json.loads(args.params) if args.params else None,
        password_column=args.password_column,
        batch_size=args.batch_size,
        limit=args.limit,
        dry_run=args.dry_run,
        backup_path=args.backup,
        allow_password_column=args.allow_password_column,
        in_place=args.in_place,
        mode=args.mode,
        progress=(lambda message: print(message, file=sys.stderr)) if args.progress else None,
    )
    stats = run_database_migration(config)
    if args.json:
        _print_json(stats.to_dict())
    else:
        print(f"scanned {stats.scanned}; changed {stats.changed}; skipped {stats.skipped}; failed {stats.failed}")
        if stats.backup_path:
            print(f"backup: {stats.backup_path} (contains hashes; protect it)")
        print(f"elapsed: {stats.elapsed_seconds}s; dry-run: {stats.dry_run}")
    return 0 if stats.failed == 0 else 1


def _dashboard(args: argparse.Namespace) -> int:
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("the dashboard only binds to a loopback address")
    if not 1 <= args.port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    import uvicorn

    from .dashboard.app import app as dashboard_app

    url = f"http://{args.host}:{args.port}/"
    print(f"{APP_NAME} dashboard: {url}")
    print("Local only. Press Ctrl+C to stop.")
    if not args.no_open:
        import webbrowser

        webbrowser.open(url)
    uvicorn.run(dashboard_app, host=args.host, port=args.port, log_level="warning")
    return 0


def _inspect(args: argparse.Namespace) -> int:
    info = detect(args.value)
    _print_json(info.to_public_dict())
    return 0 if info.known else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=APP_NAME, description="Password hashing benchmark, audit, and migration toolkit")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    parser.add_argument("--policy", help="path to a policy JSON file")
    parser.add_argument("--overrides", help="path to organization policy overrides")
    subparsers = parser.add_subparsers(dest="command", required=True)

    policy_parser = subparsers.add_parser("policy", help="inspect or export policy data")
    policy_parser.add_argument("policy_command", nargs="?", choices=["show", "check", "export"], default="show")
    policy_parser.add_argument("--output", help="export path")
    policy_parser.set_defaults(func=_policy)

    hash_parser = subparsers.add_parser("hash", help="create a hash (password is read from a prompt or stdin)")
    hash_parser.add_argument("--algorithm", default="argon2id")
    hash_parser.add_argument("--params", help="JSON object of algorithm parameters")
    hash_parser.add_argument("--allow-unsafe", action="store_true", help="allow fast, non-password hashes")
    hash_parser.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    hash_parser.set_defaults(func=_hash)

    verify_parser = subparsers.add_parser("verify", help="verify a password against an encoded hash")
    verify_parser.add_argument("encoded", help="encoded hash value")
    verify_parser.add_argument("--password-stdin", action="store_true")
    verify_parser.set_defaults(func=_verify)

    bench_parser = subparsers.add_parser("benchmark", help="measure hash cost on this machine")
    bench_parser.add_argument("--algorithm", action="append", help="algorithm to measure (repeatable)")
    bench_parser.add_argument("--params", help="JSON parameters for a single --algorithm")
    bench_parser.add_argument("--samples", type=int, default=5)
    bench_parser.add_argument("--warmups", type=int, default=1)
    bench_parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    bench_parser.add_argument("--latency-budget", type=float, default=DEFAULT_LATENCY_P95_MS)
    bench_parser.add_argument("--memory-budget", type=float, default=DEFAULT_MEMORY_BUDGET_MIB)
    bench_parser.add_argument("--calibrate", action="store_true", help="search for parameters inside the budgets")
    bench_parser.add_argument("--no-memory", action="store_true", help="skip child-process memory measurement")
    bench_parser.add_argument("--no-save", action="store_true")
    bench_parser.add_argument("--out", help="result JSON path")
    bench_parser.add_argument("--json", action="store_true")
    bench_parser.set_defaults(func=_benchmark)

    rec_parser = subparsers.add_parser("recommend", help="rank algorithms for stated constraints")
    rec_parser.add_argument("--latency-budget", type=float, default=DEFAULT_LATENCY_P95_MS)
    rec_parser.add_argument("--memory-budget", type=float, default=DEFAULT_MEMORY_BUDGET_MIB)
    rec_parser.add_argument("--peak-logins", type=float, default=25.0)
    rec_parser.add_argument("--fips", action="store_true", help="require a FIPS-approved construction")
    rec_parser.add_argument("--no-long-passwords", action="store_true")
    rec_parser.add_argument("--memory-hard-only", action="store_true")
    rec_parser.add_argument("--require", action="append", help="restrict to an algorithm (repeatable)")
    rec_parser.add_argument("--measured", help="benchmark result JSON to use")
    rec_parser.add_argument("--json", action="store_true")
    rec_parser.set_defaults(func=_recommend)


    audit_parser = subparsers.add_parser("audit", help="classify a hash dump without cracking it")
    audit_parser.add_argument("input", help="CSV, TSV, JSON, or JSONL user dump")
    audit_parser.add_argument("--column", help="hash column name (auto-detected when omitted)")
    audit_parser.add_argument("--id-column", help="identifier column (optional)")
    audit_parser.add_argument("--format", default="auto", choices=["auto", "csv", "tsv", "json", "jsonl"])
    audit_parser.add_argument("--delimiter", help="CSV delimiter")
    audit_parser.add_argument("--encoding", default="utf-8-sig")
    audit_parser.add_argument("--limit", type=int, default=DEFAULT_AUDIT_ROW_LIMIT)
    audit_parser.add_argument("--show-samples", action="store_true", help="include masked samples instead of aggregate-only output")
    audit_parser.add_argument("--json", action="store_true")
    audit_parser.add_argument("--out", help="write the report JSON here")
    audit_parser.set_defaults(func=_audit)

    migrate_parser = subparsers.add_parser("migrate", help="stage or rehash database rows with a rollback backup")
    migrate_parser.add_argument("--url", required=True, help="SQLAlchemy database URL")
    migrate_parser.add_argument("--table", required=True)
    migrate_parser.add_argument("--id-column", default="id")
    migrate_parser.add_argument("--hash-column", required=True)
    migrate_parser.add_argument("--target-column", help="destination column (required unless rolling back)")
    migrate_parser.add_argument("--algorithm", default="argon2id")
    migrate_parser.add_argument("--params", help="JSON parameters for the target algorithm")
    migrate_parser.add_argument("--mode", choices=["copy", "rehash"], default="copy")
    migrate_parser.add_argument("--password-column", help="plaintext column; only for staging or evaluation")
    migrate_parser.add_argument("--allow-password-column", action="store_true")
    migrate_parser.add_argument("--in-place", action="store_true", help="allow target-column == hash-column")
    migrate_parser.add_argument("--batch-size", type=int, default=500)
    migrate_parser.add_argument("--limit", type=int)
    migrate_parser.add_argument("--backup", help="backup JSONL path; defaults to the state directory")
    migrate_parser.add_argument("--rollback", metavar="BACKUP", help="restore a previous backup and exit")
    migrate_parser.add_argument("--dry-run", action="store_true")
    migrate_parser.add_argument("--progress", action="store_true")
    migrate_parser.add_argument("--json", action="store_true")
    migrate_parser.set_defaults(func=_migrate)
    dash_parser = subparsers.add_parser("dashboard", help="run the local-only benchmark and audit dashboard")
    dash_parser.add_argument("--host", default=DEFAULT_LOCAL_BIND, help="loopback address only")
    dash_parser.add_argument("--port", type=int, default=8765)
    dash_parser.add_argument("--no-open", action="store_true", help="do not open a browser")
    dash_parser.set_defaults(func=_dashboard)

    cost_parser = subparsers.add_parser("cost", help="estimate attacker time and rental cost from illustrative rates")
    cost_parser.add_argument("--algorithm", default="argon2id")
    cost_parser.add_argument("--params", help="JSON parameters for the algorithm")
    cost_parser.add_argument("--guesses", type=float, default=1e12, help="candidate count (default: 1e12)")
    cost_parser.add_argument("--parallel", type=int, default=1, help="number of identical accelerators")
    cost_parser.add_argument("--cost-per-hour", type=float, help="USD per accelerator-hour")
    cost_parser.add_argument("--examples", help="attacker examples JSON path")
    cost_parser.add_argument("--compare", action="store_true", help="compare policy-recommended configurations")
    cost_parser.add_argument("--json", action="store_true")
    cost_parser.set_defaults(func=_cost)

    screen_parser = subparsers.add_parser("screen", help="screen a password against policy, blocklist, and optionally breaches")
    screen_parser.add_argument("--username", help="account identifier used to reject context words")
    screen_parser.add_argument("--mfa", action="store_true", help="apply the MFA password length floor")
    screen_parser.add_argument("--min-length", type=int, help="override the policy minimum length")
    screen_parser.add_argument("--hibp", action="store_true", help="opt in to the Pwned Passwords range API")
    screen_parser.add_argument("--password-stdin", action="store_true")
    screen_parser.add_argument("--json", action="store_true", help="accepted for consistency; output is always JSON")
    screen_parser.set_defaults(func=_screen)

    inspect_parser = subparsers.add_parser("inspect", help="identify a stored hash without displaying it")
    inspect_parser.add_argument("value")
    inspect_parser.set_defaults(func=_inspect)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (PolicyError, HashError, MigrationError, CostModelError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

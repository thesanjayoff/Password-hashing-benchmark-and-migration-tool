from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from .. import APP_NAME, __version__
from ..audit import AuditOptions, audit_file
from ..benchmark import (
    BenchmarkTarget,
    benchmark_targets,
    load_run,
    save_run,
)
from ..config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_LATENCY_P95_MS,
    DEFAULT_LOCAL_BIND,
    DEFAULT_MEMORY_BUDGET_MIB,
    DEFAULT_PEAK_LOGINS_PER_SECOND,
    DATA_HANDLING_STATEMENT,
    OUTBOUND_CONNECTIONS,
    state_dir,
)
from ..policy import load_policy, policy_warnings
from ..recommend import RecommendationRequest, recommend

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
ALLOWED_ALGORITHMS = ("argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "pbkdf2_sha512")
LATEST_RUN = "latest-benchmark.json"

app = FastAPI(title=f"{APP_NAME} dashboard", docs_url=None, redoc_url=None, openapi_url=None)
app.mount(
    "/static",
    StaticFiles(directory=Path(__file__).resolve().parent / "static"),
    name="static",
)
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def _require_local_post(request: Request) -> None:
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    if request.headers.get("x-kadavuchol") != "1":
        raise HTTPException(status_code=403, detail="missing local dashboard header")
    origin = request.headers.get("origin")
    if origin:
        if urlparse(origin).netloc != request.headers.get("host", ""):
            raise HTTPException(status_code=403, detail="cross-origin request refused")


def _latest_run_path() -> Path:
    path = state_dir() / "dashboard"
    path.mkdir(parents=True, exist_ok=True)
    return path / LATEST_RUN


def _latest_run():
    path = _latest_run_path()
    if not path.exists():
        return None
    try:
        return load_run(path)
    except (ValueError, OSError, TypeError):
        return None


class BenchmarkRequest(BaseModel):
    algorithms: list[str] = Field(default_factory=lambda: ["argon2id", "scrypt", "bcrypt"])
    samples: int = Field(default=3, ge=1, le=9)
    concurrency: int = Field(default=1, ge=1, le=16)
    memory: bool = True


class RecommendRequest(BaseModel):
    latency_budget_ms: float = Field(default=DEFAULT_LATENCY_P95_MS, ge=50, le=5000)
    memory_budget_mib: float = Field(default=DEFAULT_MEMORY_BUDGET_MIB, ge=16, le=4096)
    peak_logins_per_second: float = Field(default=DEFAULT_PEAK_LOGINS_PER_SECOND, ge=1, le=10000)
    fips_required: bool = False
    long_passwords: bool = True


def _policy_summary() -> dict[str, Any]:
    policy = load_policy()
    return {
        "version": policy.version,
        "generated_at": policy.generated_at.isoformat() if policy.generated_at else None,
        "review_due": policy.review_due.isoformat() if policy.review_due else None,
        "stale_days": policy.stale_after_days,
        "warnings": policy_warnings(policy),
        "password_policy": {
            key: policy.password_policy.get(key)
            for key in (
                "min_length_single_factor",
                "min_length_with_mfa",
                "max_length_supported",
                "composition_rules",
                "periodic_rotation",
            )
        },
        "algorithms": {
            name: {
                "recommended": policy.algorithm(name).get("recommended"),
                "minimum": policy.algorithm(name).get("minimum"),
                "fips": policy.algorithm(name).get("fips"),
            }
            for name in ALLOWED_ALGORITHMS
            if policy.algorithm(name)
        },
    }


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "app_name": APP_NAME,
            "version": __version__,
            "bind": DEFAULT_LOCAL_BIND,
            "data_handling": DATA_HANDLING_STATEMENT,
            "outbound": OUTBOUND_CONNECTIONS,
        },
    )


@app.get("/api/state")
def state() -> dict[str, Any]:
    run = _latest_run()
    return {
        "app": APP_NAME,
        "version": __version__,
        "policy": _policy_summary(),
        "latest_run": run.to_dict() if run else None,
        "limits": {"max_upload_bytes": MAX_UPLOAD_BYTES},
    }


@app.post("/api/benchmark")
def run_benchmark(payload: BenchmarkRequest, request: Request) -> dict[str, Any]:
    _require_local_post(request)
    requested = [name for name in payload.algorithms if name in ALLOWED_ALGORITHMS]
    if not requested:
        raise HTTPException(status_code=400, detail="select at least one supported algorithm")
    policy = load_policy()
    targets = []
    for name in requested:
        algorithm = policy.algorithm(name)
        if algorithm:
            targets.append(BenchmarkTarget(name, dict(algorithm.get("recommended") or {})))
    if not targets:
        raise HTTPException(status_code=400, detail="policy has no parameters for that selection")
    run = benchmark_targets(
        targets,
        samples=payload.samples,
        warmups=1,
        concurrency=payload.concurrency,
        memory=payload.memory,
    )
    save_run(run, _latest_run_path())
    return {"run": run.to_dict()}


@app.post("/api/recommend")
def run_recommend(payload: RecommendRequest, request: Request) -> dict[str, Any]:
    _require_local_post(request)
    run = _latest_run()
    request_data = RecommendationRequest(
        latency_budget_ms=payload.latency_budget_ms,
        memory_budget_mib=payload.memory_budget_mib,
        peak_logins_per_second=payload.peak_logins_per_second,
        fips_required=payload.fips_required,
        long_passwords=payload.long_passwords,
        allow_non_memory_hard=True,
    )
    report = recommend(request_data, measurements=run.measurements if run else None)
    return report.to_dict()


@app.post("/api/audit")
async def run_audit(
    request: Request,
    file: UploadFile = File(...),
    show_samples: bool = Form(False),
    column: str | None = Form(None),
    limit: int = Form(250_000),
) -> dict[str, Any]:
    _require_local_post(request)
    if limit < 1 or limit > 5_000_000:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 5,000,000")
    suffix = Path(file.filename or "upload.csv").suffix.lower()
    if suffix not in {".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".txt"}:
        raise HTTPException(status_code=400, detail="only CSV, TSV, JSON, JSONL, or text dumps are accepted")
    total = 0
    temporary = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    path = Path(temporary.name)
    try:
        while chunk := await file.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="upload exceeds 25 MiB")
            temporary.write(chunk)
        temporary.close()
        options = AuditOptions(
            column=column or None,
            fmt="auto",
            row_limit=limit,
            restricted=not show_samples,
        )
        report = audit_file(path, options)
        return report.to_dict()
    finally:
        try:
            temporary.close()
        finally:
            path.unlink(missing_ok=True)


@app.get("/api/health")
def health() -> JSONResponse:
    return JSONResponse({"ok": True, "app": APP_NAME, "version": __version__})

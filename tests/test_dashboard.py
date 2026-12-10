from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from kadavuchol.dashboard.app import app

HEADERS = {"X-Kadavuchol": "1"}


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("KADAVUCHOL_HOME", str(tmp_path / "home"))


@pytest.fixture()
def client():
    return TestClient(app)


def test_index_has_security_headers_and_brand(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "Kadavuchol" in response.text
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-frame-options"] == "DENY"


def test_state_reports_policy_and_no_secrets(client: TestClient) -> None:
    response = client.get("/api/state")
    assert response.status_code == 200
    payload = response.json()
    assert payload["policy"]["version"]
    assert payload["latest_run"] is None
    assert "unsalted_sha1$" not in response.text


def test_post_requires_local_header(client: TestClient) -> None:
    response = client.post("/api/recommend", json={})
    assert response.status_code == 403


def test_recommend_fips_returns_pbkdf2(client: TestClient) -> None:
    response = client.post("/api/recommend", headers=HEADERS, json={"fips_required": True})
    assert response.status_code == 200
    names = {item["algorithm"] for item in response.json()["recommendations"]}
    assert names == {"pbkdf2_sha256", "pbkdf2_sha512"}


def test_benchmark_rejects_unknown_algorithm(client: TestClient) -> None:
    response = client.post("/api/benchmark", headers=HEADERS, json={"algorithms": ["md5"]})
    assert response.status_code == 400


def test_audit_upload_is_aggregate_only(client: TestClient) -> None:
    dump = (
        b"id,password_hash\n"
        b"1,$2b$12$lLr2/uFC1YcVQnCTsiRXSeVIEGJ58OLewN59rEU4YdJEI5Xqh0A0.\n"
        b"2,unsalted_sha1$" + b"a" * 40 + b"\n"
    )
    response = client.post(
        "/api/audit",
        headers=HEADERS,
        files={"file": ("users.csv", dump, "text/csv")},
        data={"show_samples": "false"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["rows_scanned"] == 2
    assert payload["samples"] == {}
    assert "$2b$12$lLr2" not in response.text


def test_audit_rejects_wrong_extension(client: TestClient) -> None:
    response = client.post(
        "/api/audit",
        headers=HEADERS,
        files={"file": ("users.exe", b"nope", "application/octet-stream")},
    )
    assert response.status_code == 400


def test_cross_origin_post_is_refused(client: TestClient) -> None:
    response = client.post(
        "/api/recommend",
        headers={**HEADERS, "Origin": "http://evil.example"},
        json={},
    )
    assert response.status_code == 403

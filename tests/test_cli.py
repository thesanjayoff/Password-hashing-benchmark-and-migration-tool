from __future__ import annotations

import json

from kadavuchol.cli import main


def test_policy_check_exits_zero() -> None:
    assert main(["policy", "check"]) == 0


def test_inspect_does_not_print_raw_hash(capsys) -> None:
    code = main(["inspect", "$2b$12$lLr2/uFC1YcVQnCTsiRXSeVIEGJ58OLewN59rEU4YdJEI5Xqh0A0."])
    captured = capsys.readouterr()
    assert code == 0
    assert "bcrypt" in captured.out
    assert "$2b$12$lLr2" not in captured.out


def test_recommend_json_is_parseable(capsys) -> None:
    assert main(["recommend", "--fips", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert {item["algorithm"] for item in payload["recommendations"]} == {
        "pbkdf2_sha256",
        "pbkdf2_sha512",
    }


def test_benchmark_fast_algorithm_without_saving(tmp_path, capsys) -> None:
    assert (
        main(
            [
                "benchmark",
                "--algorithm",
                "md5",
                "--samples",
                "1",
                "--concurrency",
                "1",
                "--no-memory",
                "--no-save",
            ]
        )
        == 0
    )
    assert "md5" in capsys.readouterr().out
